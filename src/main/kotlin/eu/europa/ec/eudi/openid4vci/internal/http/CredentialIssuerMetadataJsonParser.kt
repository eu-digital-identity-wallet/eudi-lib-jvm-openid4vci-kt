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

import com.nimbusds.jose.CompressionAlgorithm
import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import eu.europa.ec.eudi.openid4vci.*
import eu.europa.ec.eudi.openid4vci.CredentialIssuerMetadataValidationError.InvalidCredentialIssuerId
import eu.europa.ec.eudi.openid4vci.internal.*
import kotlinx.serialization.*
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.nullable
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.*
import java.net.URI
import java.time.Duration
import java.util.*
import kotlin.time.Duration.Companion.seconds

internal object CredentialIssuerMetadataJsonParser {
    fun parseMetaData(
        json: String,
        issuer: CredentialIssuerId,
    ): CredentialIssuerMetadata {
        val metadata =
            try {
                JsonSupport.decodeFromString<CredentialIssuerMetadataTO>(json)
            } catch (t: Throwable) {
                throw CredentialIssuerMetadataError.NonParseableCredentialIssuerMetadata(t)
            }
        return metadata.toDomain(issuer)
    }
}

/**
 * The metadata of a Credentials that can be issued by a Credential Issuer.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("format")
private sealed interface CredentialSupportedTO {
    val format: String
    val scope: String?
    val cryptographicBindingMethodsSupported: List<String>?
    val proofTypesSupported: Map<String, ProofTypeSupportedMetaTO>?
    val credentialMetadata: CredentialMetadataTO?
    val embeddedDisclosurePolicy: JsonElement?

    fun toDomain(): CredentialConfiguration
}

private fun JsonElement?.toEmbeddedDisclosurePolicy(): EmbeddedDisclosurePolicy? =
    this?.let { EmbeddedDisclosurePolicy(JsonSupport.encodeToString(it)) }

@Serializable
private data class ArfAnnex2CredentialReusePolicyOptionTO(
    @SerialName(ETSI119472Part3.REUSE_POLICY_OPTION_DETAILS) @Required val details: List<String>,
    @SerialName(ETSI119472Part3.REUSE_POLICY_OPTION_BATCH_SIZE) val batchSize: Int? = null,
    @SerialName(ETSI119472Part3.REUSE_POLICY_OPTION_TRIGGER_UNUSED) val reissueTriggerUnused: Int? = null,
    @SerialName(ETSI119472Part3.REUSE_POLICY_OPTION_TRIGGER_LIFETIME) val reissueTriggerLifetimeLeft: Long? = null,
) {
    fun toDomain(): List<EudiReusePolicy> =
        EudiReusePolicy.fromDetails(
            details = details.map { EudiReusePolicyType.fromJsonValue(it) },
            batchSize = batchSize,
            reissueTriggerUnused = reissueTriggerUnused,
            reissueTriggerLifetimeLeft = reissueTriggerLifetimeLeft?.seconds,
        )
}

@Serializable
private data class CredentialReusePolicyTO(
    @SerialName(ETSI119472Part3.CREDENTIAL_REUSE_POLICY_ID) @Required val id: String,
    @SerialName(ETSI119472Part3.CREDENTIAL_REUSE_POLICY_OPTIONS) val options: List<JsonElement>? = null,
) {
    fun toDomain(): CredentialReusePolicy =
        when (id) {
            ETSI119472Part3.REUSE_POLICY_ARF_ANNEX_II -> {
                val parsed =
                    options
                        .orEmpty()
                        .flatMap {
                            JsonSupport.decodeFromJsonElement<ArfAnnex2CredentialReusePolicyOptionTO>(it).toDomain()
                        }
                CredentialReusePolicy.EUDI(parsed)
            }

            else -> {
                CredentialReusePolicy.None
            }
        }
}

@Serializable
private data class CredentialMetadataTO(
    @SerialName("display") val display: List<CredentialSupportedDisplayTO>? = null,
    @SerialName("claims") val claims: List<ClaimTO>? = null,
    @Serializable(with = KeepKnownReusePolicies::class)
    @SerialName(ETSI119472Part3.CREDENTIAL_REUSE_POLICY) val credentialReusePolicy: CredentialReusePolicyTO? = null,
) {
    fun toDomain(): CredentialMetadata {
        val display = display?.map { it.toDomain() }.orEmpty()
        val claims = claims?.map { it.toDomain() }.orEmpty()
        val reusePolicy = credentialReusePolicy?.toDomain() ?: CredentialReusePolicy.None
        return CredentialMetadata(display, claims, reusePolicy)
    }
}

private object KeepKnownReusePolicies : JsonTransformingSerializer<CredentialReusePolicyTO>(CredentialReusePolicyTO.serializer()) {
    override fun transformDeserialize(element: JsonElement): JsonElement {
        // For unknown policies, replace with a JSON object whose id won't match
        // any known policy, so toDomain() will map it to CredentialReusePolicy.None
        return if (element.isKnown())
            element
        else
            buildJsonObject { put("id", "unknown") }
    }

    private val knownPolicies = setOf(ETSI119472Part3.REUSE_POLICY_ARF_ANNEX_II)

    private fun JsonElement.isKnown(): Boolean =
        when (this) {
            is JsonObject -> {
                val policyId = get("id")?.takeIf { it is JsonPrimitive }?.jsonPrimitive?.contentOrNull
                policyId != null && policyId in knownPolicies
            }

            else -> {
                false
            }
        }
}

@Serializable
private data class ProofTypeSupportedMetaTO(
    @SerialName("proof_signing_alg_values_supported") val algorithms: List<String> = emptyList(),
    @SerialName("key_attestations_required") val keyAttestationRequirement: KeyAttestationRequirementTO? = null,
)

@Serializable
private data class KeyAttestationRequirementTO(
    @SerialName(OpenId4VCISpec.KEY_ATTESTATION_KEY_STORAGE) val keyStorage: List<AttackPotentialResistance>? = null,
    @SerialName(OpenId4VCISpec.KEY_ATTESTATION_USER_AUTHENTICATION) val userAuthentication: List<AttackPotentialResistance>? = null,
    @SerialName(TS3.PREFERRED_KEY_STORAGE_STATUS_PERIOD) val preferredKeyStorageStatusPeriod: DurationAsSeconds? = null,
)

/**
 * The data of a Verifiable Credentials issued as an ISO mDL.
 */
@Suppress("unused")
@Serializable
@SerialName(FORMAT_MSO_MDOC)
private data class MsdMdocCredentialTO(
    @SerialName("format") @Required override val format: String = FORMAT_MSO_MDOC,
    @SerialName("scope") override val scope: String? = null,
    @SerialName("cryptographic_binding_methods_supported")
    override val cryptographicBindingMethodsSupported: List<String>? = null,
    @SerialName("credential_signing_alg_values_supported")
    val credentialSigningAlgorithmsSupported: List<Int>? = null,
    @SerialName("proof_types_supported")
    override val proofTypesSupported: Map<String, ProofTypeSupportedMetaTO>? = null,
    @SerialName("doctype") @Required val docType: String,
    @SerialName("credential_metadata") override val credentialMetadata: CredentialMetadataTO? = null,
    @SerialName("embedded_disclosure_policy")
    @Serializable(with = JsonNullPreservingSerializer::class)
    override val embeddedDisclosurePolicy: JsonElement? = null,
) : CredentialSupportedTO {
    init {
        require(format == FORMAT_MSO_MDOC) { "invalid format '$format'" }
    }

    override fun toDomain(): MsoMdocCredential {
        val bindingMethods =
            cryptographicBindingMethodsSupported
                .orEmpty()
                .map { cryptographicBindingMethodOf(it) }

        val proofTypesSupported = proofTypesSupported?.toProofTypes().orEmpty()
        val cryptographicSuitesSupported = credentialSigningAlgorithmsSupported.orEmpty().map { CoseAlgorithm(it) }

        if (bindingMethods.isNotEmpty()) {
            require(proofTypesSupported.values.isNotEmpty()) {
                "Proof types must be specified if cryptographic binding methods are specified"
            }
        } else {
            require(proofTypesSupported.values.isEmpty()) {
                "Proof types cannot be specified if cryptographic binding methods are not specified"
            }
        }

        return MsoMdocCredential(
            scope,
            bindingMethods,
            cryptographicSuitesSupported,
            proofTypesSupported,
            credentialMetadata?.toDomain(),
            docType,
            embeddedDisclosurePolicy.toEmbeddedDisclosurePolicy(),
        )
    }
}

@Suppress("unused")
@Serializable
@SerialName(FORMAT_SD_JWT_VC)
private data class SdJwtVcCredentialTO(
    @SerialName("format") @Required override val format: String = FORMAT_SD_JWT_VC,
    @SerialName("scope") override val scope: String? = null,
    @SerialName("cryptographic_binding_methods_supported")
    override val cryptographicBindingMethodsSupported: List<String>? = null,
    @SerialName("credential_signing_alg_values_supported")
    val credentialSigningAlgorithmsSupported: List<String>? = null,
    @SerialName("proof_types_supported")
    override val proofTypesSupported: Map<String, ProofTypeSupportedMetaTO>? = null,
    @SerialName("vct") val type: String,
    @SerialName("credential_metadata") override val credentialMetadata: CredentialMetadataTO? = null,
    @SerialName("embedded_disclosure_policy")
    @Serializable(with = JsonNullPreservingSerializer::class)
    override val embeddedDisclosurePolicy: JsonElement? = null,
) : CredentialSupportedTO {
    init {
        require(format == FORMAT_SD_JWT_VC) { "invalid format '$format'" }
    }

    override fun toDomain(): SdJwtVcCredential {
        val bindingMethods =
            cryptographicBindingMethodsSupported
                .orEmpty()
                .map { cryptographicBindingMethodOf(it) }

        val proofTypesSupported = proofTypesSupported?.toProofTypes().orEmpty()
        val cryptographicSuitesSupported = credentialSigningAlgorithmsSupported.orEmpty().map { JwsAlgorithm(it) }

        if (bindingMethods.isNotEmpty()) {
            require(proofTypesSupported.values.isNotEmpty()) {
                "Proof types must be specified if cryptographic binding methods are specified"
            }
        } else {
            require(proofTypesSupported.values.isEmpty()) {
                "Proof types cannot be specified if cryptographic binding methods are not specified"
            }
        }

        return SdJwtVcCredential(
            scope,
            bindingMethods,
            cryptographicSuitesSupported,
            proofTypesSupported,
            credentialMetadata?.toDomain(),
            type,
            embeddedDisclosurePolicy.toEmbeddedDisclosurePolicy(),
        )
    }
}

@Serializable
private data class W3CJsonLdCredentialDefinitionTO(
    @SerialName("@context") val context: List<String>,
    @SerialName("type") val types: List<String>,
) {
    fun toDomain(): W3CJsonLdCredentialDefinition =
        W3CJsonLdCredentialDefinition(
            context = context.map { URI(it).toURL() },
            type = types,
        )
}

/**
 * The data of a W3C Verifiable Credential issued as using Data Integrity and JSON-LD.
 */
@Suppress("unused")
@Serializable
@SerialName(FORMAT_W3C_JSONLD_DATA_INTEGRITY)
private data class W3CJsonLdDataIntegrityCredentialTO(
    @SerialName("format") @Required override val format: String = FORMAT_W3C_JSONLD_DATA_INTEGRITY,
    @SerialName("scope") override val scope: String? = null,
    @SerialName("cryptographic_binding_methods_supported")
    override val cryptographicBindingMethodsSupported: List<String>? = null,
    @SerialName("credential_signing_alg_values_supported")
    val credentialSigningAlgorithmsSupported: List<String>? = null,
    @SerialName("proof_types_supported")
    override val proofTypesSupported: Map<String, ProofTypeSupportedMetaTO>? = null,
    @SerialName("credential_definition") @Required val credentialDefinition: W3CJsonLdCredentialDefinitionTO,
    @SerialName("credential_metadata") override val credentialMetadata: CredentialMetadataTO? = null,
    @SerialName("embedded_disclosure_policy")
    @Serializable(with = JsonNullPreservingSerializer::class)
    override val embeddedDisclosurePolicy: JsonElement? = null,
) : CredentialSupportedTO {
    init {
        require(format == FORMAT_W3C_JSONLD_DATA_INTEGRITY) { "invalid format '$format'" }
    }

    override fun toDomain(): W3CJsonLdDataIntegrityCredential {
        val bindingMethods =
            cryptographicBindingMethodsSupported
                .orEmpty()
                .map { cryptographicBindingMethodOf(it) }
        val proofTypesSupported = proofTypesSupported?.toProofTypes().orEmpty()
        val cryptographicSuitesSupported = credentialSigningAlgorithmsSupported.orEmpty().map { LinkedDataAlgorithm(it) }

        if (bindingMethods.isNotEmpty()) {
            require(proofTypesSupported.values.isNotEmpty()) {
                "Proof types must be specified if cryptographic binding methods are specified"
            }
        } else {
            require(proofTypesSupported.values.isEmpty()) {
                "Proof types cannot be specified if cryptographic binding methods are not specified"
            }
        }

        return W3CJsonLdDataIntegrityCredential(
            scope = scope,
            cryptographicBindingMethodsSupported = bindingMethods,
            credentialSigningAlgorithmsSupported = cryptographicSuitesSupported,
            proofTypesSupported = proofTypesSupported,
            credentialMetadata = credentialMetadata?.toDomain(),
            credentialDefinition = credentialDefinition.toDomain(),
            embeddedDisclosurePolicy = embeddedDisclosurePolicy.toEmbeddedDisclosurePolicy(),
        )
    }
}

/**
 * The data of a W3C Verifiable Credential issued as a signed JWT using JSON-LD.
 */
@Suppress("unused")
@Serializable
@SerialName(FORMAT_W3C_JSONLD_SIGNED_JWT)
private data class W3CJsonLdSignedJwtCredentialTO(
    @SerialName("format") @Required override val format: String = FORMAT_W3C_JSONLD_SIGNED_JWT,
    @SerialName("scope") override val scope: String? = null,
    @SerialName("cryptographic_binding_methods_supported")
    override val cryptographicBindingMethodsSupported: List<String>? = null,
    @SerialName("credential_signing_alg_values_supported")
    val credentialSigningAlgorithmsSupported: List<String>? = null,
    @SerialName("proof_types_supported")
    override val proofTypesSupported: Map<String, ProofTypeSupportedMetaTO>? = null,
    @SerialName("credential_definition") @Required val credentialDefinition: W3CJsonLdCredentialDefinitionTO,
    @SerialName("credential_metadata") override val credentialMetadata: CredentialMetadataTO? = null,
    @SerialName("embedded_disclosure_policy")
    @Serializable(with = JsonNullPreservingSerializer::class)
    override val embeddedDisclosurePolicy: JsonElement? = null,
) : CredentialSupportedTO {
    init {
        require(format == FORMAT_W3C_JSONLD_SIGNED_JWT) { "invalid format '$format'" }
    }

    override fun toDomain(): W3CJsonLdSignedJwtCredential {
        val bindingMethods =
            cryptographicBindingMethodsSupported
                .orEmpty()
                .map { cryptographicBindingMethodOf(it) }

        val proofTypesSupported = proofTypesSupported?.toProofTypes().orEmpty()
        val cryptographicSuitesSupported = credentialSigningAlgorithmsSupported.orEmpty().map { LinkedDataAlgorithm(it) }

        if (bindingMethods.isNotEmpty()) {
            require(proofTypesSupported.values.isNotEmpty()) {
                "Proof types must be specified if cryptographic binding methods are specified"
            }
        } else {
            require(proofTypesSupported.values.isEmpty()) {
                "Proof types cannot be specified if cryptographic binding methods are not specified"
            }
        }

        return W3CJsonLdSignedJwtCredential(
            scope = scope,
            cryptographicBindingMethodsSupported = bindingMethods,
            credentialSigningAlgorithmsSupported = cryptographicSuitesSupported,
            proofTypesSupported = proofTypesSupported,
            credentialMetadata = credentialMetadata?.toDomain(),
            credentialDefinition = credentialDefinition.toDomain(),
            embeddedDisclosurePolicy = embeddedDisclosurePolicy.toEmbeddedDisclosurePolicy(),
        )
    }
}

/**
 * The data of a W3C Verifiable Credential issued as a signed JWT, not using JSON-LD.
 */
@Suppress("unused")
@Serializable
@SerialName(FORMAT_W3C_SIGNED_JWT)
private data class W3CSignedJwtCredentialTO(
    @SerialName("format") @Required override val format: String = FORMAT_W3C_SIGNED_JWT,
    @SerialName("scope") override val scope: String? = null,
    @SerialName("cryptographic_binding_methods_supported")
    override val cryptographicBindingMethodsSupported: List<String>? = null,
    @SerialName("credential_signing_alg_values_supported")
    val credentialSigningAlgorithmsSupported: List<String>? = null,
    @SerialName("proof_types_supported")
    override val proofTypesSupported: Map<String, ProofTypeSupportedMetaTO>? = null,
    @SerialName("credential_definition") @Required val credentialDefinition: CredentialDefinitionTO,
    @SerialName("credential_metadata") override val credentialMetadata: CredentialMetadataTO? = null,
    @SerialName("embedded_disclosure_policy")
    @Serializable(with = JsonNullPreservingSerializer::class)
    override val embeddedDisclosurePolicy: JsonElement? = null,
) : CredentialSupportedTO {
    init {
        require(format == FORMAT_W3C_SIGNED_JWT) { "invalid format '$format'" }
    }

    @Serializable
    data class CredentialDefinitionTO(
        @SerialName("type") val types: List<String>,
        @SerialName("credentialSubject") val credentialSubject: Map<String, ClaimTO>? = null,
    ) {
        fun toDomain(): W3CSignedJwtCredential.CredentialDefinition =
            W3CSignedJwtCredential.CredentialDefinition(
                type = types,
            )
    }

    override fun toDomain(): W3CSignedJwtCredential {
        val bindingMethods =
            cryptographicBindingMethodsSupported
                .orEmpty()
                .map { cryptographicBindingMethodOf(it) }

        val proofTypesSupported = proofTypesSupported?.toProofTypes().orEmpty()
        val cryptographicSuitesSupported = credentialSigningAlgorithmsSupported.orEmpty().map { JwsAlgorithm(it) }

        if (bindingMethods.isNotEmpty()) {
            require(proofTypesSupported.values.isNotEmpty()) {
                "Proof types must be specified if cryptographic binding methods are specified"
            }
        } else {
            require(proofTypesSupported.values.isEmpty()) {
                "Proof types cannot be specified if cryptographic binding methods are not specified"
            }
        }

        return W3CSignedJwtCredential(
            scope = scope,
            cryptographicBindingMethodsSupported = bindingMethods,
            credentialSigningAlgorithmsSupported = cryptographicSuitesSupported,
            proofTypesSupported = proofTypesSupported,
            credentialMetadata = credentialMetadata?.toDomain(),
            credentialDefinition = credentialDefinition.toDomain(),
            embeddedDisclosurePolicy = embeddedDisclosurePolicy.toEmbeddedDisclosurePolicy(),
        )
    }
}

@Serializable
private data class BatchCredentialIssuanceTO(
    @SerialName("batch_size") @Required val batchSize: Int,
)

/**
 * Unvalidated unsigned metadata of a Credential Issuer.
 */
@Serializable
private data class CredentialIssuerMetadataTO(
    @SerialName("credential_issuer") val credentialIssuerIdentifier: String? = null,
    @SerialName("authorization_servers") val authorizationServers: List<String>? = null,
    @SerialName("credential_endpoint") val credentialEndpoint: String? = null,
    @SerialName("nonce_endpoint") val nonceEndpoint: String? = null,
    @SerialName("deferred_credential_endpoint") val deferredCredentialEndpoint: String? = null,
    @SerialName("notification_endpoint") val notificationEndpoint: String? = null,
    @SerialName("credential_request_encryption") val credentialRequestEncryption: CredentialRequestEncryptionTO? = null,
    @SerialName("credential_response_encryption") val credentialResponseEncryption: CredentialResponseEncryptionTO? = null,
    @SerialName("batch_credential_issuance") val batchCredentialIssuance: BatchCredentialIssuanceTO? = null,
    @Serializable(with = KeepKnownConfigurations::class)
    @SerialName("credential_configurations_supported") val credentialConfigurationsSupported: Map<String, CredentialSupportedTO>? = null,
    @SerialName("display") val display: List<DisplayTO>? = null,
    @SerialName(TS3.PREFERRED_CLIENT_STATUS_PERIOD)
    @Serializable(with = DurationSecondsSerializer::class) val preferredClientStatusPeriod: Duration? = null,
    @SerialName(ETSI119472Part3.ISSUER_INFO) val issuerInfo: JsonArray? = null,
)

private object KeepKnownConfigurations : JsonTransformingSerializer<Map<String, CredentialSupportedTO>>(serializer()) {
    override fun transformDeserialize(element: JsonElement): JsonElement {
        val obj = element.jsonObject
        val keysToRemove = obj.keysOfUnknownCfgs()
        return if (keysToRemove.isEmpty())
            obj
        else
            JsonObject(obj.toMutableMap().apply { keysToRemove.forEach { remove(it) } })
    }

    private fun Map<String, JsonElement>.keysOfUnknownCfgs(): Set<String> =
        buildSet {
            this@keysOfUnknownCfgs.forEach { (k, cfg) ->
                if (!cfg.isKnown()) add(k)
            }
        }

    private val knownFormats =
        setOf(
            FORMAT_MSO_MDOC,
            FORMAT_SD_JWT_VC,
            FORMAT_W3C_SIGNED_JWT,
            FORMAT_W3C_JSONLD_SIGNED_JWT,
            FORMAT_W3C_JSONLD_DATA_INTEGRITY,
        )

    private fun JsonElement.isKnown(): Boolean =
        when (this) {
            is JsonObject -> {
                val format = get("format")?.takeIf { it is JsonPrimitive }?.jsonPrimitive?.contentOrNull
                format != null && format in knownFormats
            }

            else -> {
                false
            }
        }
}

/**
 * Converts this [CredentialResponseEncryptionTO] to a [CredentialResponseEncryption].
 */
private fun CredentialResponseEncryptionTO?.toDomain(): CredentialResponseEncryption {
    fun CredentialResponseEncryptionTO.responseEncryptionParams(): SupportedResponseEncryptionParameters {
        val encryptionAlgorithms = algorithmsSupported.map { JWEAlgorithm.parse(it) }
        val compressionAlgorithms = zipValuesSupported?.map { CompressionAlgorithm(it) }
        val encryptionMethods = methodsSupported.map { EncryptionMethod.parse(it) }
        return SupportedResponseEncryptionParameters(encryptionAlgorithms, encryptionMethods, PayloadCompression(compressionAlgorithms))
    }

    return if (null == this) {
        CredentialResponseEncryption.NotSupported
    } else {
        if (encryptionRequired) {
            CredentialResponseEncryption.Required(responseEncryptionParams())
        } else {
            CredentialResponseEncryption.SupportedNotRequired(responseEncryptionParams())
        }
    }
}

/**
 * Converts this [CredentialRequestEncryptionTO] to a [CredentialRequestEncryption].
 */
private fun CredentialRequestEncryptionTO?.toDomain(): CredentialRequestEncryption {
    fun CredentialRequestEncryptionTO.requestEncryptionParams(): SupportedRequestEncryptionParameters {
        val encryptionKeys = JWKSet.parse(JsonSupport.encodeToString(jwks))
        val compressionAlgorithms = zipValuesSupported?.map { CompressionAlgorithm(it) }
        val encryptionMethods = methodsSupported.map { EncryptionMethod.parse(it) }
        return SupportedRequestEncryptionParameters(encryptionKeys, encryptionMethods, PayloadCompression(compressionAlgorithms))
    }

    return if (null == this) {
        CredentialRequestEncryption.NotSupported
    } else {
        if (encryptionRequired) {
            CredentialRequestEncryption.Required(requestEncryptionParams())
        } else {
            CredentialRequestEncryption.SupportedNotRequired(requestEncryptionParams())
        }
    }
}

@Serializable
private data class CredentialRequestEncryptionTO(
    @SerialName("jwks") @Required val jwks: JsonObject,
    @SerialName("enc_values_supported") @Required val methodsSupported: List<String>,
    @SerialName("zip_values_supported") val zipValuesSupported: List<String>? = emptyList(),
    @SerialName("encryption_required") @Required val encryptionRequired: Boolean = false,
)

@Serializable
private data class CredentialResponseEncryptionTO(
    @SerialName("alg_values_supported") val algorithmsSupported: List<String>,
    @SerialName("enc_values_supported") val methodsSupported: List<String>,
    @SerialName("zip_values_supported") val zipValuesSupported: List<String>? = emptyList(),
    @SerialName("encryption_required") val encryptionRequired: Boolean = false,
)

/**
 * Display properties of a supported credential type for a certain language.
 */
@Serializable
private data class CredentialSupportedDisplayTO(
    @SerialName("name") @Required val name: String,
    @SerialName("locale") val locale: String? = null,
    @SerialName("logo") val logo: LogoObject? = null,
    @SerialName("description") val description: String? = null,
    @SerialName("background_color") val backgroundColor: String? = null,
    @SerialName("background_image") val backgroundImage: BackgroundImageTO? = null,
    @SerialName("text_color") val textColor: String? = null,
) {
    /**
     * Utility method to convert a [CredentialSupportedDisplayTO] transfer object to the respective [Display] domain object.
     */
    fun toDomain(): Display {
        fun LogoObject.toLogo(): Display.Logo =
            Display.Logo(
                uri?.let { URI.create(it) },
                alternativeText,
            )

        fun BackgroundImageTO.toURI(): URI = URI.create(uri)

        return Display(
            name,
            locale?.let { Locale.forLanguageTag(it) },
            logo?.toLogo(),
            description,
            backgroundColor,
            backgroundImage?.toURI(),
            textColor,
        )
    }
}

/**
 * Logo information.
 */
@Serializable
private data class BackgroundImageTO(
    @SerialName("uri") val uri: String,
)

/**
 * Logo information.
 */
@Serializable
private data class LogoObject(
    @SerialName("uri") val uri: String? = null,
    @SerialName("alt_text") val alternativeText: String? = null,
)

/**
 * The details of a Claim.
 */
@Serializable
private data class ClaimTO(
    @SerialName("path") val path: JsonArray,
    @SerialName("mandatory") val mandatory: Boolean? = null,
    @SerialName("display") val display: List<DisplayTO>? = null,
) {
    fun toDomain(): Claim =
        Claim(
            mandatory = mandatory == true,
            path = path.asClaimPath(),
            display = display?.map { it.toClaimDisplay() } ?: emptyList(),
        )
}

/**
 * Display properties of a Claim.
 */
@Serializable
private data class DisplayTO(
    @SerialName("name") val name: String? = null,
    @SerialName("locale") val locale: String? = null,
    @SerialName("logo") val logo: LogoObject? = null,
) {
    /**
     * Converts a [DisplayTO] to a [Display] instance.
     */
    fun toDomain(): Display {
        fun LogoObject.toLogo(): Display.Logo = Display.Logo(uri?.let { URI.create(it) }, alternativeText)
        return Display(name ?: "", locale?.let { Locale.forLanguageTag(it) }, logo?.toLogo())
    }

    fun toClaimDisplay(): Claim.Display = Claim.Display(name, locale?.let { languageTag -> Locale.forLanguageTag(languageTag) })
}

private fun Map<String, ProofTypeSupportedMetaTO>.toProofTypes(): ProofTypesSupported? =
    map { (type, meta) -> proofTypeMeta(type, meta) }
        .toSet()
        .takeIf { it.isNotEmpty() }
        ?.let { ProofTypesSupported(it) }

private fun ProofTypesSupported?.orEmpty(): ProofTypesSupported = this ?: ProofTypesSupported.Empty

private fun proofTypeMeta(
    type: String,
    meta: ProofTypeSupportedMetaTO,
): ProofTypeMeta =
    when (type) {
        "jwt" -> {
            val algorithms = meta.algorithms.map { JWSAlgorithm.parse(it) }
            val keyAttestationRequirement = meta.keyAttestationRequirement?.toDomain()
            ProofTypeMeta.Jwt(algorithms, keyAttestationRequirement)
        }

        "attestation" if meta.keyAttestationRequirement != null -> {
            val algorithms = meta.algorithms.map { JWSAlgorithm.parse(it) }
            val keyAttestationRequirement = meta.keyAttestationRequirement.toDomain()
            ProofTypeMeta.Attestation(algorithms, keyAttestationRequirement)
        }

        "attestation" -> {
            ProofTypeMeta.Unsupported(type, "missing key_attestations_required")
        }

        else -> {
            ProofTypeMeta.Unsupported(type)
        }
    }

private fun KeyAttestationRequirementTO.toDomain(): KeyAttestationRequirement =
    KeyAttestationRequirement(
        keyStorage,
        userAuthentication,
        preferredKeyStorageStatusPeriod?.let { PositiveDuration(it) },
    )

/**
 * Utility method to convert a list of string to a list of [CryptographicBindingMethod].
 */
private fun cryptographicBindingMethodOf(s: String): CryptographicBindingMethod =
    when {
        s == "jwk" -> CryptographicBindingMethod.JWK
        s == "cose_key" -> CryptographicBindingMethod.COSE
        s.startsWith("did") -> CryptographicBindingMethod.DID(s)
        else -> CryptographicBindingMethod.Other(s)
    }

/**
 * Converts and validates [CredentialIssuerMetadataTO] as [CredentialIssuerMetadata] instance.
 */
private fun CredentialIssuerMetadataTO.toDomain(expectedIssuer: CredentialIssuerId): CredentialIssuerMetadata {
    fun ensureHttpsUrl(
        s: String,
        ex: (Throwable) -> Throwable,
    ) = HttpsUrl(s).ensureSuccess(ex)

    val credentialIssuerIdentifier =
        ensureNotNull(credentialIssuerIdentifier) {
            InvalidCredentialIssuerId(IllegalArgumentException("missing credential_issuer"))
        }.let {
            CredentialIssuerId(it).ensureSuccess(CredentialIssuerMetadataValidationError::InvalidCredentialIssuerId)
        }.also {
            ensure(it == expectedIssuer) {
                InvalidCredentialIssuerId(
                    IllegalArgumentException("credentialIssuerIdentifier does not match expected value"),
                )
            }
        }

    val authorizationServers =
        (authorizationServers)
            ?.map { ensureHttpsUrl(it, CredentialIssuerMetadataValidationError::InvalidAuthorizationServer) }
            ?: listOf(credentialIssuerIdentifier.value)

    val credentialEndpoint =
        ensureNotNull(credentialEndpoint) {
            CredentialIssuerMetadataValidationError.InvalidCredentialEndpoint(IllegalArgumentException("missing credential_endpoint"))
        }.let {
            CredentialIssuerEndpoint(it).ensureSuccess(CredentialIssuerMetadataValidationError::InvalidCredentialEndpoint)
        }

    val nonceEndpoint =
        nonceEndpoint?.let {
            CredentialIssuerEndpoint(it).ensureSuccess(CredentialIssuerMetadataValidationError::InvalidNonceEndpoint)
        }

    val deferredCredentialEndpoint =
        deferredCredentialEndpoint?.let {
            CredentialIssuerEndpoint(it).ensureSuccess(CredentialIssuerMetadataValidationError::InvalidDeferredCredentialEndpoint)
        }

    val notificationEndpoint =
        notificationEndpoint?.let {
            CredentialIssuerEndpoint(it).ensureSuccess(CredentialIssuerMetadataValidationError::InvalidNotificationEndpoint)
        }

    val credentialsSupported =
        credentialConfigurationsSupported
            ?.map { (id, credentialSupportedTO) ->
                val credentialId = CredentialConfigurationIdentifier(id)
                val credential =
                    runCatching {
                        credentialSupportedTO.toDomain()
                    }.ensureSuccess(CredentialIssuerMetadataValidationError::InvalidCredentialsSupported)
                credentialId to credential
            }?.filter { (_, credentialConfiguration) ->
                ProofTypesSupported.Empty == credentialConfiguration.proofTypesSupported ||
                    credentialConfiguration.proofTypesSupported.values.any { it !is ProofTypeMeta.Unsupported }
            }?.toMap()
    ensure(!credentialsSupported.isNullOrEmpty()) { CredentialIssuerMetadataValidationError.CredentialsSupportedRequired() }

    val display = display?.map(DisplayTO::toDomain) ?: emptyList()

    val batchIssuance =
        batchCredentialIssuance?.let {
            runCatching {
                BatchCredentialIssuance.Supported(it.batchSize)
            }.ensureSuccess { CredentialIssuerMetadataValidationError.InvalidBatchSize() }
        } ?: BatchCredentialIssuance.NotSupported

    val credentialRequestEncryption = credentialRequestEncryption.toDomain()
    val credentialResponseEncryption = credentialResponseEncryption.toDomain()

    // If issuer supports or requires credential response encryption then it must advertise its request encryption capabilities
    if (credentialResponseEncryption !is CredentialResponseEncryption.NotSupported) {
        ensure(credentialRequestEncryption !is CredentialRequestEncryption.NotSupported) {
            CredentialIssuerMetadataValidationError.CredentialRequestEncryptionMustExistIfCredentialResponseEncryptionExists()
        }
    }

    val preferredClientStatusPeriod =
        preferredClientStatusPeriod?.let {
            PositiveDuration.of(it).ensureSuccess(CredentialIssuerMetadataValidationError::InvalidPreferredClientStatusPeriod)
        }

    val issuerInfo =
        issuerInfo?.let { json ->
            IssuerInfo.fromJson(json).getOrElse {
                throw CredentialIssuerMetadataValidationError.InvalidIssuerInfo(it)
            }
        }

    return CredentialIssuerMetadata(
        credentialIssuerIdentifier,
        authorizationServers,
        credentialEndpoint,
        nonceEndpoint,
        deferredCredentialEndpoint,
        notificationEndpoint,
        credentialRequestEncryption,
        credentialResponseEncryption,
        batchIssuance,
        credentialsSupported,
        display,
        preferredClientStatusPeriod,
        issuerInfo,
        null,
    )
}

/**
 * Serializer for optional [JsonElement] members that need to distinguish a JSON `null` from an absent member.
 *
 * By default, a JSON `null` is decoded as a Kotlin `null` for nullable properties. The [descriptor] of this serializer
 * is marked as nullable, so that it receives the JSON `null` and decodes it as [JsonNull].
 */
private object JsonNullPreservingSerializer : KSerializer<JsonElement?> {
    override val descriptor: SerialDescriptor = JsonElement.serializer().descriptor.nullable

    override fun serialize(
        encoder: Encoder,
        value: JsonElement?,
    ): Unit = throw UnsupportedOperationException()

    override fun deserialize(decoder: Decoder): JsonElement {
        check(decoder is JsonDecoder)
        return decoder.decodeJsonElement()
    }
}
