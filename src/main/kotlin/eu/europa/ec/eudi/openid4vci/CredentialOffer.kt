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
package eu.europa.ec.eudi.openid4vci

import eu.europa.ec.eudi.openid4vci.internal.CredentialOfferRequestResolver
import eu.europa.ec.eudi.openid4vci.internal.createAuthorizationCodeGrantCredentialOffer
import eu.europa.ec.eudi.openid4vci.internal.ensure
import io.ktor.client.*
import io.ktor.http.*
import java.io.Serializable

/**
 * A Credential Offer.
 */
@ConsistentCopyVisibility
data class CredentialOffer internal constructor(
    val credentialIssuerIdentifier: CredentialIssuerId,
    val credentialIssuerMetadata: CredentialIssuerMetadata,
    val authorizationServerMetadata: CIAuthorizationServerMetadata,
    val credentialConfigurationIdentifiers: List<CredentialConfigurationIdentifier>,
    val grants: Grants? = null,
    val exchangeEncryptionSpecification: ExchangeEncryptionSpecification,
    val dPoPCtx: DPoPCtx?,
) : Serializable {
    init {
        require(credentialConfigurationIdentifiers.isNotEmpty()) { "credentials must not be empty" }
        if (grants is Grants.AuthorizationCode) {
            requireNotNull(authorizationServerMetadata.authorizationEndpointURI) {
                "Credential Offer requires Authorization Code Grant, but the Authorization Server does not support it"
            }
        }
    }

    companion object {
        suspend fun resolve(
            requestEncryptionSpecFactory: RequestEncryptionSpecFactory = RequestEncryptionSpecFactory.DEFAULT,
            responseEncryptionSpecFactory: ResponseEncryptionSpecFactory = ResponseEncryptionSpecFactory.DEFAULT,
            httpClient: HttpClient,
            config: OpenId4VCIConfig,
            uri: String,
        ): Result<CredentialOffer> =
            runCatchingCancellable {
                val request = CredentialOfferRequest(uri).getOrThrow()
                val resolver =
                    CredentialOfferRequestResolver(
                        httpClient,
                        requestEncryptionSpecFactory,
                        responseEncryptionSpecFactory,
                    )
                resolver.resolve(config, request).getOrThrow()
            }

        suspend fun resolve(
            requestEncryptionSpecFactory: RequestEncryptionSpecFactory = RequestEncryptionSpecFactory.DEFAULT,
            responseEncryptionSpecFactory: ResponseEncryptionSpecFactory = ResponseEncryptionSpecFactory.DEFAULT,
            httpClient: HttpClient,
            config: OpenId4VCIConfig,
            request: CredentialOfferRequest,
        ): Result<CredentialOffer> =
            runCatchingCancellable {
                val resolver =
                    CredentialOfferRequestResolver(
                        httpClient,
                        requestEncryptionSpecFactory,
                        responseEncryptionSpecFactory,
                    )
                resolver.resolve(config, request).getOrThrow()
            }

        /**
         * Attempts to establish a [CredentialOffer] context for a wallet initiated flow,
         * optionally specifying an authorization server.
         *
         * The credential offer created will be using the Authorization Code Grant
         *
         * @param requestEncryptionSpecFactory a factory method to generate the issuance request encryption
         * @param responseEncryptionSpecFactory a factory method to generate the issuance response encryption
         * @param config  wallet's configuration options
         * @param credentialIssuerId The Credential Issuer
         * @param credentialConfigurationIdentifiers the list of the credential configurations to include in the offer
         * @param authorizationServer the authorization server (`iss` claim) that is used by the credential issuer
         * for the Authorization Code Grant.
         * It is optional and defaults to `null`. It must be provided in cases where
         * the Credential Issuer and the Authorization server are separate entities.
         *
         * @return the established [CredentialOffer] context or a failure if such a context cannot be agreed
         */
        suspend fun walletInitiated(
            requestEncryptionSpecFactory: RequestEncryptionSpecFactory = RequestEncryptionSpecFactory.DEFAULT,
            responseEncryptionSpecFactory: ResponseEncryptionSpecFactory = ResponseEncryptionSpecFactory.DEFAULT,
            httpClient: HttpClient,
            config: OpenId4VCIConfig,
            credentialIssuerId: CredentialIssuerId,
            credentialConfigurationIdentifiers: List<CredentialConfigurationIdentifier>,
            authorizationServer: HttpsUrl? = null,
        ): Result<CredentialOffer> =
            runCatchingCancellable {
                val request =
                    CredentialOfferRequest.PassByValue(
                        createAuthorizationCodeGrantCredentialOffer(
                            credentialIssuerId,
                            credentialConfigurationIdentifiers,
                            authorizationServer,
                        ),
                    )

                resolve(
                    requestEncryptionSpecFactory,
                    responseEncryptionSpecFactory,
                    httpClient,
                    config,
                    request,
                ).getOrThrow()
            }
    }
}

/**
 * The Id of a Credential Issuer. An [HttpsUrl] that has no fragment or query parameters.
 */
@JvmInline
value class CredentialIssuerId private constructor(
    val original: String,
) {
    override fun toString(): String = original

    val value: HttpsUrl
        get() = HttpsUrl(original).getOrThrow()

    companion object {
        /**
         * Parses the provided [value] as an [HttpsUrl] and tries to create a [CredentialIssuerId].
         */
        operator fun invoke(value: String): Result<CredentialIssuerId> =
            HttpsUrl(value)
                .mapCatching {
                    require(
                        it.value
                            .toURI()
                            .fragment
                            .isNullOrBlank(),
                    ) { "CredentialIssuerId must not have a fragment" }
                    require(it.value.query.isNullOrBlank()) { "CredentialIssuerId must not have query parameters " }
                    CredentialIssuerId(value)
                }
    }
}

/**
 * The Grant Types a Credential Issuer can process for a Credential Offer.
 */
sealed interface Grants : Serializable {
    /**
     * Data for an Authorization Code Grant. [issuerState], if provided, must not be blank.
     */
    data class AuthorizationCode(
        val issuerState: String? = null,
        val authorizationServer: HttpsUrl? = null,
    ) : Grants {
        init {
            issuerState?.let {
                require(issuerState.isNotBlank()) { "issuerState cannot be blank" }
            }
        }
    }

    /**
     * Data for a Pre-Authorized Code Grant. [preAuthorizedCode] must not be blank.
     */
    data class PreAuthorizedCode(
        val preAuthorizedCode: String,
        val txCode: TxCode? = null,
        val authorizationServer: HttpsUrl? = null,
    ) : Grants {
        init {
            require(preAuthorizedCode.isNotBlank()) { "preAuthorizedCode cannot be blank" }
        }
    }

    /**
     * Data for either an Authorization Code Grant or a Pre-Authorized Code Grant.
     */
    data class Both(
        val authorizationCode: AuthorizationCode,
        val preAuthorizedCode: PreAuthorizedCode,
    ) : Grants {
        init {
            // CredentialOfferRequestResolver resolves the metadata of the first Authorization Server.
            // see: Grants.authServer(): HttpsUrl?
            // To avoid issues, require AuthorizationCode and PreAuthorizedCode use the same Authorization Server.
            if (null != authorizationCode.authorizationServer && null != preAuthorizedCode.authorizationServer) {
                require(authorizationCode.authorizationServer == preAuthorizedCode.authorizationServer) {
                    "authorizationCode, and preAuthorizedCode must contain the same authorizationServer"
                }
            }
        }
    }

    fun authorizationCode(): AuthorizationCode? =
        when (this) {
            is PreAuthorizedCode -> null
            is Both -> authorizationCode
            is AuthorizationCode -> this
        }

    fun preAuthorizedCode(): PreAuthorizedCode? =
        when (this) {
            is PreAuthorizedCode -> this
            is Both -> preAuthorizedCode
            is AuthorizationCode -> null
        }
}

data class TxCode(
    val inputMode: TxCodeInputMode = TxCodeInputMode.NUMERIC,
    val length: Int? = null,
    val description: String? = null,
) {
    init {
        description?.let {
            ensure(it.length <= DESCRIPTION_MAX_SIZE) {
                val er = IllegalArgumentException("Transaction code description over $DESCRIPTION_MAX_SIZE characters")
                CredentialOfferRequestValidationError.InvalidCredentials(er).toException()
            }
        }
    }

    companion object {
        private const val DESCRIPTION_MAX_SIZE = 300
    }
}

enum class TxCodeInputMode {
    NUMERIC,
    TEXT,
}

/**
 * Credential Offer request.
 */
sealed interface CredentialOfferRequest : Serializable {
    /**
     * A Credential Offer request that was passed using the 'credential_offer' query parameter.
     */
    @JvmInline
    value class PassByValue(
        val value: String,
    ) : CredentialOfferRequest

    /**
     * A Credential Offer request that must be resolved using the 'credential_offer_uri' parameter.
     */
    @JvmInline
    value class PassByReference(
        val value: HttpsUrl,
    ) : CredentialOfferRequest

    companion object {
        /**
         * Parses a URL to a [CredentialOfferRequest].
         *
         * In case of [Result.Failure] a [CredentialOfferRequestException] is thrown.
         */
        operator fun invoke(url: String): Result<CredentialOfferRequest> =
            runCatching {
                val builder =
                    runCatching {
                        URLBuilder(url)
                    }.getOrElse { CredentialOfferRequestError.NonParsableCredentialOfferEndpointUrl(it).raise() }

                val parameters = builder.parameters
                val maybeByValue = parameters[OpenId4VCISpec.CREDENTIAL_OFFER]
                val maybeByReference = parameters[OpenId4VCISpec.CREDENTIAL_OFFER_URI]

                when {
                    !maybeByValue.isNullOrBlank() && !maybeByReference.isNullOrBlank() -> {
                        CredentialOfferRequestValidationError.OneOfCredentialOfferOrCredentialOfferUri.raise()
                    }

                    !maybeByValue.isNullOrBlank() -> {
                        PassByValue(maybeByValue)
                    }

                    !maybeByReference.isNullOrBlank() -> {
                        HttpsUrl(maybeByReference)
                            .map { PassByReference(it) }
                            .getOrElse { CredentialOfferRequestValidationError.InvalidCredentialOfferUri(it).raise() }
                    }

                    else -> {
                        CredentialOfferRequestValidationError.OneOfCredentialOfferOrCredentialOfferUri.raise()
                    }
                }
            }
    }
}

/**
 * Errors that can occur while trying to validate and resolve a [CredentialOfferRequest].
 */
sealed interface CredentialOfferRequestError : Serializable {
    /**
     * The Credential Offer Endpoint URL could not be parsed.
     */
    data class NonParsableCredentialOfferEndpointUrl(
        val reason: Throwable,
    ) : CredentialOfferRequestError

    /**
     * The Credential Offer object could not be fetched.
     */
    data class UnableToFetchCredentialOffer(
        val reason: Throwable,
    ) : CredentialOfferRequestError

    /**
     * The Credential Offer object could not be parsed.
     */
    data class NonParseableCredentialOffer(
        val reason: Throwable,
    ) : CredentialOfferRequestError

    /**
     * The metadata of the Credential Issuer could not be resolved.
     */
    data class UnableToResolveCredentialIssuerMetadata(
        val reason: Throwable,
    ) : CredentialOfferRequestError

    /**
     * The metadata of the Authorization Server could not be resolved.
     */
    data class UnableToResolveAuthorizationServerMetadata(
        val reason: Throwable,
    ) : CredentialOfferRequestError

    /**
     * Wraps this [CredentialOfferRequestError] to a [CredentialOfferRequestException].
     */
    fun toException(): CredentialOfferRequestException = CredentialOfferRequestException(this)

    /**
     * Wraps this [CredentialOfferRequestError] to a [CredentialOfferRequestException] and throws it.
     */
    fun raise(): Nothing = throw toException()
}

/**
 * Validation error that can occur while trying to validate a [CredentialOfferRequest].
 */
sealed interface CredentialOfferRequestValidationError : CredentialOfferRequestError {
    /**
     * The Credential Offer Endpoint URL either contained neither the 'credential_offer' nor the 'credential_offer_uri'
     * parameter or contained both of them.
     */
    data object OneOfCredentialOfferOrCredentialOfferUri : CredentialOfferRequestValidationError {
        @Suppress("unused")
        private fun readResolve(): Any = OneOfCredentialOfferOrCredentialOfferUri
    }

    /**
     * The 'credentials_offer_uri' parameter contained in the Credential Offer Endpoint URL was not a valid [HttpsUrl].
     */
    data class InvalidCredentialOfferUri(
        val reason: Throwable,
    ) : CredentialOfferRequestValidationError

    /**
     * The Id of the Credential Issuer is not valid.
     */
    data class InvalidCredentialIssuerId(
        val reason: Throwable,
    ) : CredentialOfferRequestValidationError

    /**
     * The Credentials of a Credential Offer are not valid.
     */
    data class InvalidCredentials(
        val reason: Throwable,
    ) : CredentialOfferRequestValidationError

    /**
     * The Grants of a Credential Offer are not valid.
     */
    data class InvalidGrants(
        val reason: Throwable,
    ) : CredentialOfferRequestValidationError

    /**
     * The Credential Offer contains Grant Types not supported by the Wallet.
     */
    class UnsupportedGrants(
        val reason: Throwable,
    ) : CredentialOfferRequestValidationError
}

/**
 * An exception indicating a [CredentialOfferRequestError] occurred while trying to validate or resolve a [CredentialOfferRequest].
 */
data class CredentialOfferRequestException(
    val error: CredentialOfferRequestError,
) : Exception()
