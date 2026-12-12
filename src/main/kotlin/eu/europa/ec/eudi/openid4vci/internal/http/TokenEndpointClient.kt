/*
 * Copyright (c) 2023-2026 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package eu.europa.ec.eudi.openid4vci.internal.http

import eu.europa.ec.eudi.openid4vci.*
import eu.europa.ec.eudi.openid4vci.CredentialIssuanceError.AccessTokenRequestFailed
import eu.europa.ec.eudi.openid4vci.Grants.PreAuthorizedCode
import eu.europa.ec.eudi.openid4vci.internal.GrantedAuthorizationDetailsSerializer
import eu.europa.ec.eudi.openid4vci.internal.JsonSupport
import eu.europa.ec.eudi.openid4vci.internal.TokenResponse
import eu.europa.ec.eudi.openid4vci.internal.clientAttestationHeaders
import io.ktor.client.*
import io.ktor.client.call.*
import io.ktor.client.request.*
import io.ktor.client.request.forms.*
import io.ktor.http.*
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import java.net.URI
import java.time.Clock

/**
 * Sealed hierarchy of possible responses to an Access Token request.
 */
internal sealed interface TokenResponseTO {
    /**
     * Successful request submission.
     *
     * @param accessToken The access token.
     * @param expiresIn Token time to live.
     * @param additionalClaims The claims of the response that are not read into the other properties, as a JSON object.
     * It is not decoded; use [from] to set it.
     */
    @Serializable
    data class Success(
        @SerialName("token_type") val tokenType: String? = null,
        @SerialName("access_token") val accessToken: String,
        @SerialName("refresh_token") val refreshToken: String? = null,
        @SerialName("expires_in") val expiresIn: Long? = null,
        @Serializable(with = GrantedAuthorizationDetailsSerializer::class)
        @SerialName(
            "authorization_details",
        ) val authorizationDetails: Map<CredentialConfigurationIdentifier, List<CredentialIdentifier>>? = null,
        @Transient val additionalClaims: String? = null,
    ) : TokenResponseTO {
        companion object {
            private val recognizedClaims: Set<String> by lazy {
                val descriptor = serializer().descriptor
                (0 until descriptor.elementsCount).map(descriptor::getElementName).toSet()
            }

            /**
             * Decodes a successful token response, keeping the claims that are not read into [Success].
             *
             * @param tokenResponse the JSON object of the token response
             * @return the response, with [additionalClaims] set to its unrecognized claims, or null if there are none
             */
            fun from(tokenResponse: JsonObject): Success =
                JsonSupport
                    .decodeFromJsonElement<Success>(tokenResponse)
                    .copy(
                        additionalClaims =
                            tokenResponse
                                .filterKeys { it !in recognizedClaims }
                                .takeIf { it.isNotEmpty() }
                                ?.let { JsonSupport.encodeToString(JsonObject(it)) },
                    )
        }
    }

    /**
     * Request failed
     *
     * @param error The error reported from the authorization server.
     * @param errorDescription A description of the error.
     */
    @Serializable
    data class Failure(
        @SerialName("error") val error: String,
        @SerialName("error_description") val errorDescription: String? = null,
    ) : TokenResponseTO

    fun tokensOrFail(clock: Clock): TokenResponse =
        when (this) {
            is Success -> {
                TokenResponse(
                    accessToken =
                        AccessToken(
                            accessToken = accessToken,
                            expiresInSec = expiresIn,
                            useDPoP = DPoP.equals(other = tokenType, ignoreCase = true),
                        ),
                    refreshToken = refreshToken?.let { RefreshToken(it) },
                    authorizationDetails = authorizationDetails ?: emptyMap(),
                    timestamp = clock.instant(),
                    additionalClaims = additionalClaims,
                )
            }

            is Failure -> {
                throw AccessTokenRequestFailed(error, errorDescription)
            }
        }
}

internal class TokenEndpointClient(
    private val credentialIssuerId: CredentialIssuerId,
    private val clock: Clock,
    private val clientId: ClientId,
    private val provisionedClientAttestation: suspend () -> ProvisionClientAttestation.Provisioned?,
    private val authFlowRedirectionURI: URI?,
    private val authServerId: HttpsUrl,
    private val challengeEndpoint: HttpsUrl?,
    private val tokenEndpoint: HttpsUrl,
    private val dPoPJwtFactory: suspend () -> DPoPJwtFactory?,
    private val isDPoPRequired: Boolean,
    private val httpClient: HttpClient,
) {
    private val isCredentialIssuerAuthorizationServer: Boolean
        get() = credentialIssuerId.toString() == authServerId.toString()

    private val challengeEndpointClient: ChallengeEndpointClient? by lazy {
        challengeEndpoint?.let { ChallengeEndpointClient(it, httpClient) }
    }

    private val getAbcaChallengeAndDPoPNonce by lazy {
        GetAbcaChallengeAndDPoPNonce(provisionedClientAttestation, challengeEndpointClient)
    }

    constructor(
        credentialIssuerId: CredentialIssuerId,
        authorizationServerMetadata: CIAuthorizationServerMetadata,
        config: OpenId4VCIConfig,
        dPoPJwtFactory: suspend () -> DPoPJwtFactory?,
        provisionedClientAttestation: suspend () -> ProvisionClientAttestation.Provisioned?,
        httpClient: HttpClient,
    ) : this(
        credentialIssuerId,
        config.clock,
        config.clientAuthentication.id,
        provisionedClientAttestation,
        authFlowRedirectionURI = config.authorizationCodeGrant?.authFlowRedirectionURI,
        authServerId = HttpsUrl(authorizationServerMetadata.issuer.value).getOrThrow(),
        challengeEndpoint =
            authorizationServerMetadata.challengeEndpointURI?.let {
                HttpsUrl(it.toString()).getOrThrow()
            },
        tokenEndpoint =
            HttpsUrl(
                requireNotNull(authorizationServerMetadata.tokenEndpointURI) {
                    "missing token_endpoint"
                }.toString(),
            ).getOrThrow(),
        dPoPJwtFactory,
        isDPoPRequired = config.dPoPUsage is DPoPUsage.Required,
        httpClient,
    )

    /**
     * Submits a request for access token in the authorization server's token endpoint passing parameters specific to the
     * authorization code flow
     *
     * @param authorizationCode The authorization code generated from the authorization server.
     * @param pkceVerifier  The code verifier that was used when submitting the Pushed Authorization Request.
     * @param credConfigIdsAsAuthDetails The list of [CredentialConfigurationIdentifier]s that have been passed to the authorization server
     * as authorization details, part of a Rich Authorization Request.
     * @return The result of the request as a pair of the access token and the optional DPoP nonce returned by the endpoint.
     */
    suspend fun requestAccessTokenAuthFlow(
        authorizationCode: AuthorizationCode,
        pkceVerifier: PKCEVerifier,
        credConfigIdsAsAuthDetails: List<CredentialConfigurationIdentifier> = emptyList(),
        dpopNonce: Nonce?,
    ): Result<Pair<TokenResponse, Nonce?>> =
        runCatchingCancellable {
            // Append authorization_details form param if needed
            val authDetails =
                credConfigIdsAsAuthDetails.takeIf { it.isNotEmpty() }?.let {
                    authorizationDetailsFormParam(credConfigIdsAsAuthDetails)
                }
            val params =
                TokenEndpointForm.authCodeFlow(
                    clientId = clientId,
                    authorizationCode = authorizationCode,
                    redirectionURI =
                        checkNotNull(authFlowRedirectionURI) {
                            "authFlowRedirectionURI must be provided when using Authorization Code flow"
                        },
                    pkceVerifier = pkceVerifier,
                    authorizationDetails = authDetails,
                )
            placeTokenRequest(params, dpopNonce)
        }

    /**
     * Submits a request for access token in the authorization server's token endpoint passing parameters specific to the
     * pre-authorization code flow
     *
     * @param preAuthorizedCode The pre-authorization code.
     * @param txCode  Extra transaction code to be passed if specified as required in the credential offer.
     * @param credConfigIdsAsAuthDetails  A list of credential configuration ids to be sent as 'authorization_details'.
     * @param dpopNonce  A DPoP nonce.
     * @return The result of the request as a pair of the access token and the optional DPoP nonce returned by the endpoint.
     */
    suspend fun requestAccessTokenPreAuthFlow(
        preAuthorizedCode: PreAuthorizedCode,
        txCode: String?,
        credConfigIdsAsAuthDetails: List<CredentialConfigurationIdentifier> = emptyList(),
        dpopNonce: Nonce?,
    ): Result<Pair<TokenResponse, Nonce?>> =
        runCatchingCancellable {
            // Append authorization_details form param if needed
            val authDetails =
                credConfigIdsAsAuthDetails.takeIf { it.isNotEmpty() }?.let {
                    authorizationDetailsFormParam(credConfigIdsAsAuthDetails)
                }
            val params =
                TokenEndpointForm.preAuthCodeFlow(
                    clientId = clientId,
                    preAuthorizedCode = preAuthorizedCode,
                    txCode = txCode,
                    authorizationDetails = authDetails,
                )
            placeTokenRequest(params, dpopNonce)
        }

    /**
     * Submits a request for refreshing an access token in the authorization server's token endpoint passing
     * the refresh token
     * @param refreshToken the token to be used for refreshing the access token
     *
     * @return the token end point response, which will include a new [TokenResponse.accessToken] and possibly
     * a new [TokenResponse.refreshToken]
     */
    suspend fun refreshAccessToken(
        refreshToken: RefreshToken,
        dpopNonce: Nonce?,
    ): Result<Pair<TokenResponse, Nonce?>> =
        runCatchingCancellable {
            val params = TokenEndpointForm.refreshAccessToken(clientId, refreshToken)
            placeTokenRequest(params, dpopNonce)
        }

    private suspend fun placeTokenRequest(
        params: Map<String, String>,
        dpopNonce: Nonce?,
    ): Pair<TokenResponse, Nonce?> {
        tailrec suspend fun requestInternal(
            existingAbcaChallenge: Nonce?,
            existingDpopNonce: Nonce?,
            retriedAbcaChallenge: Boolean,
            retriedDPoPNonce: Boolean,
        ): Pair<TokenResponseTO, Nonce?> {
            val (abcaChallenge, dpopNonce) =
                getAbcaChallengeAndDPoPNonce(
                    existingAbcaChallenge = existingAbcaChallenge,
                    existingDpopNonce = existingDpopNonce,
                )
            val clientAttestation =
                provisionedClientAttestation()?.generateClientAttestation(
                    clock,
                    clientId,
                    authServerId.value,
                    abcaChallenge,
                )
            val dpopProof =
                dPoPJwtFactory()
                    ?.createDPoPJwt(Htm.POST, tokenEndpoint.value, null, dpopNonce)
                    ?.getOrThrow()
                    ?.serialize()

            val response =
                run {
                    val formParameters =
                        Parameters.build {
                            params.entries.forEach { (k, v) -> append(k, v) }
                        }

                    httpClient.submitForm(tokenEndpoint.toString(), formParameters) {
                        dpopProof?.let { header(DPoP, it) }
                        clientAttestation?.let(::clientAttestationHeaders)
                    }
                }

            return when {
                response.status.isSuccess() -> {
                    val responseTO = TokenResponseTO.Success.from(response.body<JsonObject>())
                    val newDopNonce = response.dpopNonce()
                    responseTO to (newDopNonce ?: dpopNonce)
                }

                response.status == HttpStatusCode.BadRequest -> {
                    val errorTO = response.body<TokenResponseTO.Failure>()
                    val newAbcaChallenge = response.abcaChallege()
                    val newDopNonce = response.dpopNonce()
                    when {
                        errorTO.error == "use_dpop_nonce" && newDopNonce != null && !retriedDPoPNonce -> {
                            requestInternal(
                                existingAbcaChallenge = newAbcaChallenge ?: abcaChallenge,
                                existingDpopNonce = newDopNonce,
                                retriedAbcaChallenge = retriedAbcaChallenge,
                                retriedDPoPNonce = true,
                            )
                        }

                        errorTO.error == AttestationBasedClientAuthenticationSpec.USE_ATTESTATION_CHALLENGE_ERROR &&
                            null != newAbcaChallenge &&
                            !retriedAbcaChallenge -> {
                            requestInternal(
                                existingAbcaChallenge = newAbcaChallenge,
                                existingDpopNonce = newDopNonce ?: dpopNonce,
                                retriedAbcaChallenge = true,
                                retriedDPoPNonce = retriedDPoPNonce,
                            )
                        }

                        else -> {
                            errorTO to (newDopNonce ?: dpopNonce)
                        }
                    }
                }

                else -> {
                    throw AccessTokenRequestFailed("Token request failed with ${response.status}", "N/A")
                }
            }
        }

        val (responseTO, newDopNonce) =
            requestInternal(
                existingAbcaChallenge = null,
                existingDpopNonce = dpopNonce,
                retriedAbcaChallenge = false,
                retriedDPoPNonce = false,
            )
        val tokenResponse = responseTO.tokensOrFail(clock)
        if (isDPoPRequired && tokenResponse.accessToken !is AccessToken.DPoP) {
            val issuedType =
                if (tokenResponse.accessToken is AccessToken.Bearer) "Bearer" else "unknown"
            throw AccessTokenRequestFailed(
                "DPoP is required but Authorization Server issued $issuedType token",
                null,
            )
        }
        return tokenResponse to newDopNonce
    }

    private fun authorizationDetailsFormParam(credentialConfigurationIds: List<CredentialConfigurationIdentifier>): String {
        require(credentialConfigurationIds.isNotEmpty())
        return credentialConfigurationIds
            .map {
                it.toNimbusAuthDetail(
                    includeLocations = !isCredentialIssuerAuthorizationServer,
                    credentialIssuerId = credentialIssuerId,
                )
            }.toFormParamString()
    }
}

internal object TokenEndpointForm {
    const val AUTHORIZATION_CODE_GRANT = "authorization_code"
    const val PRE_AUTHORIZED_CODE_GRANT = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    const val REFRESH_TOKEN = "refresh_token"
    const val REDIRECT_URI_PARAM = "redirect_uri"
    const val CODE_VERIFIER_PARAM = "code_verifier"
    const val AUTHORIZATION_CODE_PARAM = "code"
    const val CLIENT_ID_PARAM = "client_id"
    const val GRANT_TYPE_PARAM = "grant_type"
    const val TX_CODE_PARAM = "tx_code"
    const val PRE_AUTHORIZED_CODE_PARAM = "pre-authorized_code"
    const val REFRESH_TOKEN_PARAM = "refresh_token"
    const val AUTHORIZATION_DETAILS = "authorization_details"

    fun authCodeFlow(
        clientId: ClientId,
        authorizationCode: AuthorizationCode,
        redirectionURI: URI,
        pkceVerifier: PKCEVerifier,
        authorizationDetails: String?,
    ): Map<String, String> =
        buildMap {
            put(CLIENT_ID_PARAM, clientId)
            put(GRANT_TYPE_PARAM, AUTHORIZATION_CODE_GRANT)
            put(AUTHORIZATION_CODE_PARAM, authorizationCode.code)
            put(REDIRECT_URI_PARAM, redirectionURI.toString())
            put(CODE_VERIFIER_PARAM, pkceVerifier.codeVerifier)
            authorizationDetails?.let { put(AUTHORIZATION_DETAILS, it) }
        }.toMap()

    fun preAuthCodeFlow(
        clientId: ClientId,
        preAuthorizedCode: PreAuthorizedCode,
        txCode: String?,
        authorizationDetails: String?,
    ): Map<String, String> =
        buildMap {
            put(CLIENT_ID_PARAM, clientId)
            put(GRANT_TYPE_PARAM, PRE_AUTHORIZED_CODE_GRANT)
            put(PRE_AUTHORIZED_CODE_PARAM, preAuthorizedCode.preAuthorizedCode)
            txCode?.let { put(TX_CODE_PARAM, it) }
            authorizationDetails?.let { put(AUTHORIZATION_DETAILS, it) }
        }.toMap()

    fun refreshAccessToken(
        clientId: String,
        refreshToken: RefreshToken,
    ): Map<String, String> =
        buildMap {
            put(CLIENT_ID_PARAM, clientId)
            put(GRANT_TYPE_PARAM, REFRESH_TOKEN)
            put(REFRESH_TOKEN_PARAM, refreshToken.refreshToken)
        }
}
