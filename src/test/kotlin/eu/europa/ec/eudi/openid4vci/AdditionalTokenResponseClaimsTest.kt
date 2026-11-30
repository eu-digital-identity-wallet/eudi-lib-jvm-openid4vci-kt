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

import io.ktor.client.engine.mock.respond
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.headers
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.builtins.serializer
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.ObjectInputStream
import java.io.ObjectOutputStream
import java.time.Duration
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class AdditionalTokenResponseClaimsTest {
    private fun tokenResponseMocker(json: String) =
        RequestMocker(
            requestMatcher = endsWith("/token", HttpMethod.Post),
            responseBuilder = {
                respond(
                    content = json,
                    status = HttpStatusCode.OK,
                    headers = headers { append(HttpHeaders.ContentType, ContentType.Application.Json.toString()) },
                )
            },
        )

    private suspend fun authorizeWithPreAuthorizedCode(
        vararg tokenResponses: String,
        block: suspend Issuer.(AuthorizedRequest) -> Unit,
    ) {
        val httpClient =
            mockedHttpClient(
                authServerWellKnownMocker(),
                credentialIssuerMetadataWellKnownMocker(),
                *tokenResponses.map(::tokenResponseMocker).toTypedArray(),
            )
        val offer =
            CredentialOffer
                .resolve(
                    httpClient = httpClient,
                    config = OpenId4VCIConfiguration,
                    uri =
                        "https://$CREDENTIAL_ISSUER_PUBLIC_URL/credentialoffer" +
                            "?credential_offer=$CredentialOfferMixedDocTypes_PRE_AUTH_GRANT",
                ).getOrThrow()
        val issuer =
            Issuer
                .make(config = OpenId4VCIConfiguration, credentialOffer = offer, httpClient = httpClient)
                .getIssuerOrThrow()
        with(issuer) {
            block(authorizeWithPreAuthorizationCode("1234").getOrThrow())
        }
    }

    @Test
    fun `claims the library does not recognize can be read after authorization`() =
        runTest {
            authorizeWithPreAuthorizedCode(
                """{ "access_token": "at", "refresh_token": "rt", "authorization_expires_in": 63071987, "vendor": "x" }""",
            ) { authorizedRequest ->
                assertEquals(63071987L, authorizedRequest.tokenResponseClaim<Long>("authorization_expires_in"))
                assertEquals("x", authorizedRequest.tokenResponseClaim<String>("vendor"))
                assertEquals(63071987L, authorizedRequest.tokenResponseClaim(Long.serializer(), "authorization_expires_in"))
            }
        }

    @Test
    fun `claims the library recognizes are not kept, nor are absent or null claims returned`() =
        runTest {
            authorizeWithPreAuthorizedCode(
                """{ "access_token": "at", "refresh_token": "rt", "expires_in": 3600, "nullable": null, "other": 1 }""",
            ) { authorizedRequest ->
                assertNull(authorizedRequest.tokenResponseClaim<String>("access_token"))
                assertNull(authorizedRequest.tokenResponseClaim<String>("refresh_token"))
                assertNull(authorizedRequest.tokenResponseClaim<Long>("expires_in"))
                assertNull(authorizedRequest.tokenResponseClaim<String>("nullable"))
                assertNull(authorizedRequest.tokenResponseClaim<Long>("missing"))
                assertEquals(1L, authorizedRequest.tokenResponseClaim<Long>("other"))
            }
        }

    @Test
    fun `there are no additional claims when the token response only has recognized ones`() =
        runTest {
            authorizeWithPreAuthorizedCode(
                """{ "access_token": "at", "refresh_token": "rt", "expires_in": 3600 }""",
            ) { authorizedRequest ->
                assertNull(authorizedRequest.additionalTokenResponseClaims)
                assertNull(authorizedRequest.tokenResponseClaim<Long>("authorization_expires_in"))
            }
        }

    @Test
    fun `a refresh replaces the claims with those of the refresh response`() =
        runTest {
            authorizeWithPreAuthorizedCode(
                """{ "access_token": "at", "refresh_token": "rt", "authorization_expires_in": 1000, "first": 1 }""",
                """{ "access_token": "at2", "refresh_token": "rt2", "second": 2 }""",
            ) { authorizedRequest ->
                val refreshed = authorizedRequest.refresh().getOrThrow()

                assertEquals(2L, refreshed.tokenResponseClaim<Long>("second"))
                assertNull(refreshed.tokenResponseClaim<Long>("first"))
                assertNull(refreshed.tokenResponseClaim<Long>("authorization_expires_in"))
            }
        }

    @Test
    fun `a refresh response without additional claims leaves none`() =
        runTest {
            authorizeWithPreAuthorizedCode(
                """{ "access_token": "at", "refresh_token": "rt", "first": 1 }""",
                """{ "access_token": "at2", "refresh_token": "rt2" }""",
            ) { authorizedRequest ->
                assertNull(authorizedRequest.refresh().getOrThrow().additionalTokenResponseClaims)
            }
        }

    @Test
    fun `an authorized request survives java serialization with its additional claims`() {
        val original =
            AuthorizedRequest(
                accessToken = AccessToken.Bearer("at", Duration.ofMinutes(1)),
                refreshToken = RefreshToken("rt"),
                credentialIdentifiers = emptyMap(),
                timestamp = Instant.parse("2026-01-01T00:00:00Z"),
                authorizationServerDpopNonce = null,
                resourceServerDpopNonce = null,
                grant = Grant.PreAuthorizedCodeGrant,
                additionalTokenResponseClaims = """{"authorization_expires_in":1000}""",
            )
        // Read a claim first, as a cached parse must not get in the way of serializing
        assertEquals(1000L, original.tokenResponseClaim<Long>("authorization_expires_in"))

        val bytes = ByteArrayOutputStream().also { ObjectOutputStream(it).use { out -> out.writeObject(original) } }.toByteArray()
        val restored = ObjectInputStream(ByteArrayInputStream(bytes)).use { it.readObject() as AuthorizedRequest }

        assertEquals(original, restored)
        assertEquals(1000L, restored.tokenResponseClaim<Long>("authorization_expires_in"))
    }
}
