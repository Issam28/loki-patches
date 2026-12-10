/*
 * Copyright (C) 2026 Doom's Morphe Patches / Loki Patches contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.loki.patches.universal

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstruction
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.instructions
import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.mutableClassDefBy
import app.morphe.patcher.patch.patch
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import java.util.logging.Logger

private val log = Logger.getLogger("FixFirebase")

/**
 * Private method in FirebaseInstallationServiceClient that computes the app's SHA-1 cert hash via
 * GMS AndroidUtilsLight.getPackageCertificateHashBytes(). May be inlined by R8 on some builds.
 */
private val firebaseFingerprintHashFingerprint = Fingerprint(
    definingClass = "Lcom/google/firebase/installations/remote/FirebaseInstallationServiceClient;",
    name = "getFingerprintHashForPackage",
    returnType = "Ljava/lang/String;",
    accessFlags = listOf(AccessFlags.PRIVATE),
    parameters = listOf(),
)

/**
 * FirebaseInstallationServiceClient.openHttpURLConnection(URL, String): attaches the X-Android-Cert
 * header used by Firebase Installations / FCM push notification registration.
 */
private val firebaseOpenHttpConnectionFingerprint = Fingerprint(
    returnType = "Ljava/net/HttpURLConnection;",
    parameters = listOf("Ljava/net/URL;", "Ljava/lang/String;"),
    strings = listOf(
        "X-Android-Cert",
        "Firebase Installations Service is unavailable. Please try again later.",
    ),
)

/**
 * Finds every `const-string vKey, "X-Android-Cert"` in [method] and, for the matching
 * `addRequestProperty(vKey, vVal)` or `setRequestProperty(vKey, vVal)` call right after it,
 * inserts `const-string vVal, "<hash>"` immediately before the invoke.
 *
 * Returns how many call sites were patched.
 */
private fun patchAndroidCertHeaderCalls(method: MutableMethod, hash: String): Int {
    val insns = method.instructions.toList()
    val targets = mutableListOf<Pair<Int, Int>>() // (invokeIndex, valueRegister)

    for (i in insns.indices) {
        val insn = insns[i]
        if (insn.opcode != Opcode.CONST_STRING && insn.opcode != Opcode.CONST_STRING_JUMBO) continue
        val str = ((insn as? ReferenceInstruction)?.reference as? StringReference)?.string ?: continue
        if (str != "X-Android-Cert") continue
        val keyReg = (insn as? OneRegisterInstruction)?.registerA ?: continue

        // Look ahead for the matching addRequestProperty / setRequestProperty call using keyReg.
        val limit = minOf(insns.size, i + 25)
        for (j in (i + 1) until limit) {
            val call = insns[j]
            val mr = (call as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (mr.name != "addRequestProperty" && mr.name != "setRequestProperty") continue
            if (mr.parameterTypes.size != 2 || mr.parameterTypes[0] != "Ljava/lang/String;" || mr.parameterTypes[1] != "Ljava/lang/String;") continue

            val connReg: Int
            val argKeyReg: Int
            val valueReg: Int
            when {
                call.opcode == Opcode.INVOKE_VIRTUAL && call is FiveRegisterInstruction -> {
                    connReg = call.registerC
                    argKeyReg = call.registerD
                    valueReg = call.registerE
                }
                call.opcode == Opcode.INVOKE_VIRTUAL_RANGE && call is RegisterRangeInstruction -> {
                    connReg = call.startRegister
                    argKeyReg = call.startRegister + 1
                    valueReg = call.startRegister + 2
                }
                else -> continue
            }

            if (argKeyReg == keyReg && valueReg != connReg && valueReg != argKeyReg && valueReg in 0..255) {
                targets += j to valueReg
                break
            }
        }
    }

    // Insert from highest index to lowest so earlier instruction indices stay valid.
    for ((invokeIdx, valueReg) in targets.sortedByDescending { it.first }) {
        method.addInstruction(invokeIdx, "const-string v$valueReg, \"$hash\"")
    }
    return targets.size
}

/**
 * Spoofs the X-Android-Cert SHA-1 certificate fingerprint sent to Firebase services (Installations,
 * FCM push notifications, Remote Config, Auth) back to the app's original signing certificate.
 */
@Suppress("unused")
val fixFirebaseAfterResigningPatch = patch(
    name = "Fix Firebase after re-signing",
    description = "Fixes Firebase push notifications, Remote Config, and Auth after re-signing by spoofing the original certificate SHA-1 hash.",
    default = false,
) {
    dependsOn(extractApkCertificatePatch)

    execute {
        val hash = OriginalCert.sha1?.uppercase()
            ?: throw PatchException(
                "No original certificate SHA-1 found. Ensure 'Provide Original app certificate' can read " +
                    "the stock APK, or enter the 40-char SHA-1 manually in its options."
            )

        var patchedSites = 0

        // Fix 1: Direct override of FirebaseInstallationServiceClient.getFingerprintHashForPackage()
        // when R8 has not inlined it.
        firebaseFingerprintHashFingerprint.methodOrNull?.let { method ->
            method.addInstructions(
                0,
                """
                    const-string v0, "$hash"
                    return-object v0
                """,
            )
            patchedSites++
        }

        // Fix 2: Patch X-Android-Cert header injection in FirebaseInstallationServiceClient.openHttpURLConnection()
        // (essential when R8 inlines getFingerprintHashForPackage, as in LinkedIn).
        val patchedMethods = mutableSetOf<String>()
        firebaseOpenHttpConnectionFingerprint.methodOrNull?.let { method ->
            val count = patchAndroidCertHeaderCalls(method, hash)
            if (count > 0) {
                patchedMethods += "${method.definingClass}->${method.name}"
                patchedSites += count
            }
        }

        // Fix 3: Catch any other Firebase SDK HTTP client setting X-Android-Cert (e.g. Remote Config, Auth).
        val otherFirebaseClasses = mutableListOf<ClassDef>()
        classDefForEach { classDef ->
            if (!classDef.type.startsWith("Lcom/google/firebase/")) return@classDefForEach
            val hasHeader = classDef.methods.any { m ->
                m.implementation?.instructions?.any { insn ->
                    ((insn as? ReferenceInstruction)?.reference as? StringReference)?.string == "X-Android-Cert"
                } == true
            }
            if (hasHeader) otherFirebaseClasses += classDef
        }

        for (classDef in otherFirebaseClasses) {
            val mutableClass = mutableClassDefBy(classDef)
            for (method in mutableClass.methods) {
                val id = "${method.definingClass}->${method.name}"
                if (id in patchedMethods) continue
                patchedSites += patchAndroidCertHeaderCalls(method, hash)
            }
        }

        if (patchedSites > 0) {
            log.info("Patched $patchedSites Firebase X-Android-Cert site(s) with SHA-1 $hash")
        } else {
            log.warning("No Firebase X-Android-Cert sites found in this APK.")
        }
    }
}
