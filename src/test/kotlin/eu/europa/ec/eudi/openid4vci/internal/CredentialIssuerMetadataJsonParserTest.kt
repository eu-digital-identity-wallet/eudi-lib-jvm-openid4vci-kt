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
package eu.europa.ec.eudi.openid4vci.internal

import eu.europa.ec.eudi.openid4vci.*
import eu.europa.ec.eudi.openid4vci.internal.http.CredentialIssuerMetadataJsonParser
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.toJavaDuration

class CredentialIssuerMetadataJsonParserTest {
    @Test
    fun `parsing valid preferred_key_storage_status_period succeeds`() {
        val json = getResourceAsText("well-known/openid-credential-issuer_attestation_proof_supported.json")
        val credentialIssuerMetadata = CredentialIssuerMetadataJsonParser.parseMetaData(json, SampleIssuer.Id)

        val credentialConfiguration =
            assertNotNull(
                credentialIssuerMetadata.credentialConfigurationsSupported[
                    CredentialConfigurationIdentifier(
                        "eu.europa.ec.eudiw.pid_vc_sd_jwt",
                    ),
                ],
            )

        val jwtProof = assertNotNull(credentialConfiguration.proofTypesSupported[ProofType.JWT])
        check(jwtProof is ProofTypeMeta.Jwt)
        val keyAttestationRequirement = assertNotNull(jwtProof.keyAttestationRequirement)
        assertEquals(1.days.toJavaDuration(), keyAttestationRequirement.preferredKeyStorageStatusPeriod?.value)

        val attestationProof = assertNotNull(credentialConfiguration.proofTypesSupported[ProofType.ATTESTATION])
        check(attestationProof is ProofTypeMeta.Attestation)
        assertEquals(1.days.toJavaDuration(), attestationProof.keyAttestationRequirement.preferredKeyStorageStatusPeriod?.value)
    }

    @Test
    fun `trying to parse negative preferred_key_storage_status_period fails`() {
        val json = getResourceAsText("well-known/openid-credential-issuer_invalid_attestation_proof_supported.json")
        val exception =
            assertFailsWith<CredentialIssuerMetadataValidationError.InvalidCredentialsSupported> {
                CredentialIssuerMetadataJsonParser.parseMetaData(json, SampleIssuer.Id)
            }
        val cause = assertIs<IllegalArgumentException>(exception.cause)
        assertEquals("Duration must be positive", cause.message)
    }

    @Test
    fun `succeeds when jwt proof does not require key attestation`() {
        val json = getResourceAsText("well-known/openid-credential-issuer_jwt_proof_no_keyattestation.json")
        val metadata = CredentialIssuerMetadataJsonParser.parseMetaData(json, SampleIssuer.Id)
        val credentialConfiguration =
            assertNotNull(
                metadata.credentialConfigurationsSupported[CredentialConfigurationIdentifier("eu.europa.ec.eudiw.pid_vc_sd_jwt")],
            )
        assertEquals(1, credentialConfiguration.proofTypesSupported.values.size)

        val jwtProof = assertIs<ProofTypeMeta.Jwt>(credentialConfiguration.proofTypesSupported[ProofType.JWT])
        assertNull(jwtProof.keyAttestationRequirement)
    }

    @Test
    fun `credential configuration without a supported proof type is filtered out`() {
        val json = getResourceAsText("well-known/openid-credential-issuer_attestation_proof_without_key_attestations_required.json")
        val metadata = CredentialIssuerMetadataJsonParser.parseMetaData(json, SampleIssuer.Id)

        assertEquals(
            setOf(CredentialConfigurationIdentifier("eu.europa.ec.eudiw.pid_vc_sd_jwt")),
            metadata.credentialConfigurationsSupported.keys,
        )
    }

    @Test
    fun `succeeds when credential configuration supports either jwt proofs or attestation proofs`() {
        fun test(
            resource: String,
            assertions: (CredentialConfiguration) -> Unit,
        ) {
            val json = getResourceAsText(resource)
            val metadata = CredentialIssuerMetadataJsonParser.parseMetaData(json, SampleIssuer.Id)
            assertTrue { metadata.credentialConfigurationsSupported.isNotEmpty() }
            metadata.credentialConfigurationsSupported.values.forEach {
                assertions(it)
            }
        }

        test("well-known/openid-credential-issuer_only_jwt_proof.json") {
            assertNotNull(it.proofTypesSupported[ProofType.JWT])
            assertNull(it.proofTypesSupported[ProofType.ATTESTATION])
        }

        test("well-known/openid-credential-issuer_only_attestation_proof.json") {
            assertNull(it.proofTypesSupported[ProofType.JWT])
            assertNotNull(it.proofTypesSupported[ProofType.ATTESTATION])
        }
    }

    @Test
    fun `fails when credential_issuer is not identical to the expected Credential Issuer Identifier`() {
        // Metadata declares "https://credential-issuer.example.com"
        val json = getResourceAsText("well-known/openid-credential-issuer_only_jwt_proof.json")
        listOf(
            "HTTPS://credential-issuer.example.com",
            "https://CREDENTIAL-ISSUER.example.com",
            "https://credential-issuer.example.com:443",
        ).forEach { expected ->
            assertFailsWith<CredentialIssuerMetadataValidationError.InvalidCredentialIssuerId>("Accepted for $expected") {
                CredentialIssuerMetadataJsonParser.parseMetaData(json, CredentialIssuerId(expected).getOrThrow())
            }
        }
    }

    @Test
    fun `credential configuration without embedded_disclosure_policy has no policy restrictions`() {
        val json = getResourceAsText("well-known/openid-credential-issuer_only_jwt_proof.json")
        val metadata = CredentialIssuerMetadataJsonParser.parseMetaData(json, SampleIssuer.Id)
        assertTrue(metadata.credentialConfigurationsSupported.isNotEmpty())
        metadata.credentialConfigurationsSupported.values.forEach {
            assertNull(it.embeddedDisclosurePolicy)
        }
    }

    @Test
    fun `credential configuration with embedded_disclosure_policy advertises it as a policy`() {
        val json = getResourceAsText("well-known/openid-credential-issuer_embedded_disclosure_policy.json")
        val metadata = CredentialIssuerMetadataJsonParser.parseMetaData(json, SampleIssuer.Id)
        val credentialConfiguration =
            assertNotNull(
                metadata.credentialConfigurationsSupported[CredentialConfigurationIdentifier("org.iso.18013.5.1.mDL")],
            )
        val policy = assertNotNull(credentialConfiguration.embeddedDisclosurePolicy)
        assertEquals(
            buildJsonObject {
                put("policy_uri", "https://issuer.example.com/edp/mdl/v1")
                put("policy", "none")
            },
            JsonSupport.parseToJsonElement(policy.value),
        )
    }

    @Test
    fun `credential configuration with json null embedded_disclosure_policy passes it through as json null`() {
        val json = getResourceAsText("well-known/openid-credential-issuer_embedded_disclosure_policy_null.json")
        val metadata = CredentialIssuerMetadataJsonParser.parseMetaData(json, SampleIssuer.Id)
        val credentialConfiguration =
            assertNotNull(
                metadata.credentialConfigurationsSupported[CredentialConfigurationIdentifier("org.iso.18013.5.1.mDL")],
            )
        val policy = assertNotNull(credentialConfiguration.embeddedDisclosurePolicy)
        assertEquals(JsonNull, JsonSupport.parseToJsonElement(policy.value))
    }
}
