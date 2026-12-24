/*
 * Copyright (C) 2026 Lokesh Sparrow
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.linkedin.patches.shared

import app.linkedin.patches.shared.Constants.EXTENSION_PACKAGE
import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstruction
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.addInstructionsWithLabels
import app.morphe.patcher.extensions.InstructionExtensions.getInstruction
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.patch.BytecodePatchContext
import app.morphe.patcher.patch.bytecodePatch
import app.morphe.patcher.patch.resourcePatch
import app.loki.patches.universal.LOKI_ICON
import app.loki.patches.universal.writeLokiIcon
import app.loki.patches.universal.writeLokiLogo
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod
import app.morphe.patcher.util.smali.ExternalLabel
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import org.w3c.dom.Document
import org.w3c.dom.Element

// Smali types of the extension classes the shared hooks call.
private const val EXT_SETTINGS = "$EXTENSION_PACKAGE/Settings;"
private const val EXT_NAV_PANEL = "$EXTENSION_PACKAGE/NavPanelPatch;"
private const val EXT_SDUI_FILTER = "$EXTENSION_PACKAGE/SduiComponentFilter;"
private const val EXT_SDUI_MEDIA = "$EXTENSION_PACKAGE/SduiMediaDownload;"
private const val EXT_SHORTCUT = "$EXTENSION_PACKAGE/SettingsShortcut;"

private const val LI_NAV_PANEL = "Lcom/linkedin/android/home/navpanel"
private const val LI_SDUI_FRAGMENT = "Lcom/linkedin/android/infra/sdui/view/SduiFragment;"
private const val LI_COMPONENT = "Lproto/sdui/components/core/Component;"
private const val ANDROID_COMPOSE_VIEW = "Landroidx/compose/ui/platform/AndroidComposeView;"
private const val COORDINATOR_LAYOUT = "Landroidx/coordinatorlayout/widget/CoordinatorLayout;"
private const val APP_BAR_LAYOUT = "Lcom/google/android/material/appbar/AppBarLayout;"
private const val HEADER_BEHAVIOR = "Lcom/google/android/material/appbar/HeaderBehavior;"
private const val SDUI_INFRA_LIX = "Lcom/linkedin/android/infra/lix/SduiInfraLix;"
private const val LAZY_COLUMN_TRANSFORMER = "Lcom/linkedin/sdui/transformer/impl/LazyColumnItemsTransformer;"

/** Java package of the extension, as the manifest spells class names. */
private const val EXT_JAVA_PACKAGE = "app.linkedin.extension"

/** Builds `<tag a="b" ...>` with the attributes in the given order and appends [children] to it. */
private fun Document.node(tag: String, vararg attributes: Pair<String, String>, children: List<Element> = emptyList()) =
    createElement(tag).also { element ->
        for ((key, value) in attributes) element.setAttribute(key, value)
        children.forEach(element::appendChild)
    }

/**
 * Two activities of the extension that LinkedIn's manifest has to declare, since the extension ships none:
 * the Loki Patches settings screen, and an invisible activity that receives the `lokipatches://post/...`
 * links behind the rows added to a post's ⋯ menu.
 */
private val extensionActivitiesManifestPatch = resourcePatch {
    execute {
        writeLokiIcon()
        // The app-drawer alias below draws LOKI_ICON (the L), so the logo must be in this app's resources too.
        writeLokiLogo()
        document("AndroidManifest.xml").use { manifest ->
            val application = manifest.getElementsByTagName("application").item(0)
            application.appendChild(
                manifest.node(
                    "activity",
                    "android:name" to "$EXT_JAVA_PACKAGE.SettingsActivity",
                    "android:exported" to "false",
                    "android:label" to "Loki Patches",
                    "android:theme" to "@android:style/Theme.DeviceDefault.DayNight",
                )
            )
            // Optional app-drawer entry, off until the user turns it on (General > Show in the app drawer).
            application.appendChild(
                manifest.node(
                    "activity-alias",
                    "android:name" to "$EXT_JAVA_PACKAGE.SettingsLauncher",
                    "android:targetActivity" to "$EXT_JAVA_PACKAGE.SettingsActivity",
                    "android:enabled" to "false",
                    "android:exported" to "true",
                    "android:label" to "Loki Patches",
                    "android:icon" to LOKI_ICON,
                    children = listOf(
                        manifest.node(
                            "intent-filter",
                            children = listOf(
                                manifest.node("action", "android:name" to "android.intent.action.MAIN"),
                                manifest.node("category", "android:name" to "android.intent.category.LAUNCHER"),
                            ),
                        ),
                    ),
                )
            )
            val postLinks = manifest.node(
                "intent-filter",
                children = listOf(
                    manifest.node("action", "android:name" to "android.intent.action.VIEW"),
                    manifest.node("category", "android:name" to "android.intent.category.DEFAULT"),
                    manifest.node("data", "android:scheme" to "lokipatches", "android:host" to "post"),
                ),
            )
            application.appendChild(
                manifest.node(
                    "activity",
                    "android:name" to "$EXT_JAVA_PACKAGE.PostActionActivity",
                    "android:exported" to "true",
                    "android:excludeFromRecents" to "true",
                    "android:noHistory" to "true",
                    "android:taskAffinity" to "",
                    "android:theme" to "@android:style/Theme.Translucent.NoTitleBar",
                    children = listOf(postLinks),
                )
            )
        }
    }
}

/** A fingerprint that pins a method exactly by class, name, return type and parameter types. */
private fun exactMethod(owner: String, method: String, returns: String, params: List<String>) =
    Fingerprint(definingClass = owner, name = method, returnType = returns, parameters = params)

// Launcher entry point: every LinkedIn icon and shortcut starts here.
private val mainActivityCreate = exactMethod(
    "Lcom/linkedin/android/infra/navigation/MainActivity;", "onCreate", "V", listOf("Landroid/os/Bundle;"),
)

// Builds the rows of the native "Me" side panel from the aggregated response.
private val mePanelRows = exactMethod(
    "$LI_NAV_PANEL/HomeNavPanelTransformer;", "transform", "Ljava/util/AbstractList;",
    listOf("$LI_NAV_PANEL/HomeNavPanelAggregateResponse;"),
)

// Binds one "Me" panel section and installs its own click listener.
private val mePanelSectionBind = exactMethod(
    "$LI_NAV_PANEL/presenter/HomeNavPanelSectionV2Presenter;", "onBind", "V",
    listOf("Landroidx/databinding/ViewDataBinding;"),
)

// Scroll-performance targets (matched optionally so older/newer builds never break).
private val composeCanScrollVertically = exactMethod(ANDROID_COMPOSE_VIEW, "canScrollVertically", "Z", listOf("I"))
private val appBarShouldLift = exactMethod(APP_BAR_LAYOUT, "shouldLift", "Z", listOf("Landroid/view/View;"))
private val headerOnInterceptTouchEvent = exactMethod(
    HEADER_BEHAVIOR, "onInterceptTouchEvent", "Z",
    listOf(COORDINATOR_LAYOUT, "Landroid/view/View;", "Landroid/view/MotionEvent;"),
)
private val lazyColumnTransform = exactMethod(
    LAZY_COLUMN_TRANSFORMER, "transform", "Ljava/lang/Object;",
    listOf("Ljava/lang/Object;", "Lcom/linkedin/sdui/TransformContext;"),
)

/**
 * Positions of every [opcode] instruction in the method, highest first: rewriting from the end leaves the
 * positions still to be visited untouched.
 */
private fun MutableMethod.positionsOf(opcode: Opcode): List<Int> {
    val code = implementation!!.instructions.toList()
    return code.indices.filter { code[it].opcode == opcode }.asReversed()
}

/*
 * The hooks below swap a return instruction for a call plus a fresh return, instead of inserting the call
 * before the return: a branch that targets the return directly would otherwise jump past the call.
 */

/** Ends every `return-object vX` of the method by passing vX through [hook] first. */
private fun MutableMethod.filterObjectReturns(hook: String) = positionsOf(Opcode.RETURN_OBJECT).forEach { at ->
    val reg = getInstruction<OneRegisterInstruction>(at).registerA
    replaceInstruction(at, "invoke-static/range { v$reg .. v$reg }, $hook")
    addInstructions(at + 1, "move-result-object v$reg\nreturn-object v$reg")
}

/** Runs [hook] on `this` (p0) right before every `return-void` of the method. */
private fun MutableMethod.callOnVoidReturns(hook: String) = positionsOf(Opcode.RETURN_VOID).forEach { at ->
    replaceInstruction(at, "invoke-static/range { p0 .. p0 }, $hook")
    addInstruction(at + 1, "return-void")
}

/**
 * Eliminates the two dominant UI-thread scroll jank sources observed on LinkedIn's Compose SDUI feed:
 *
 * 1. Material `AppBarLayout.shouldLift(View)` and `HeaderBehavior.onInterceptTouchEvent` call
 *    `AndroidComposeView.canScrollVertically(-1)` on every scroll frame and touch-down, triggering a full
 *    Compose semantics tree + 2D SkRegion rebuild (`getAllUncoveredSemanticsNodesToIntObjectMap`) even when
 *    accessibility is off. Skipping Compose views in `shouldLift` and checking `isPointInChildBounds` before
 *    `canDragView` eliminates ~100/sec semantics rebuilds and native SkRegion GC churn with no scroll regressions.
 * 2. Enabling LinkedIn's built-in `LazyLayoutCacheWindow` fallback (100% ahead / 50% behind) when the
 *    `SDUI_LAZY_COLUMN_CACHE_WINDOW` LIX map is empty lets Compose prefetch smoothly past 0px filtered posts
 *    instead of stalling for synchronous composition on the next visible post.
 */
private fun BytecodePatchContext.applySmoothScrollHooks() {
    val hasComposeView = composeCanScrollVertically.matchOrNull() != null

    // 1a. AppBarLayout.shouldLift(View): short-circuit before View.canScrollVertically(-1) for AndroidComposeView.
    if (hasComposeView) {
        appBarShouldLift.matchOrNull()?.method?.let { method ->
            val insns = method.implementation?.instructions?.toList().orEmpty()
            val at = insns.indexOfFirst { ins ->
                ins.opcode == Opcode.INVOKE_VIRTUAL &&
                    (ins as? ReferenceInstruction)?.reference?.let { ref ->
                        ref is MethodReference &&
                            ref.definingClass == "Landroid/view/View;" &&
                            ref.name == "canScrollVertically" &&
                            ref.parameterTypes == listOf("I") &&
                            ref.returnType == "Z"
                    } == true
            }
            if (at >= 0 && at + 1 < insns.size) {
                val invoke = insns[at] as? FiveRegisterInstruction
                val moveResult = insns[at + 1] as? OneRegisterInstruction
                if (invoke != null && moveResult != null && moveResult.opcode == Opcode.MOVE_RESULT) {
                    val targetReg = invoke.registerC
                    val resReg = moveResult.registerA
                    if (targetReg < 16 && resReg < 16 && targetReg != resReg) {
                        method.addInstructionsWithLabels(
                            at,
                            """
                                instance-of v$resReg, v$targetReg, $ANDROID_COMPOSE_VIEW
                                if-eqz v$resReg, :check_can_scroll
                                const/4 v$resReg, 0x0
                                return v$resReg
                            """,
                            ExternalLabel("check_can_scroll", method.getInstruction(at)),
                        )
                    }
                }
            }
        }
    }

    // 1b. HeaderBehavior.onInterceptTouchEvent: evaluate isPointInChildBounds before canDragView on ACTION_DOWN.
    headerOnInterceptTouchEvent.matchOrNull()?.method?.let { method ->
        val insns = method.implementation?.instructions?.toList().orEmpty()
        val canDragIdx = insns.indexOfFirst { ins ->
            ins.opcode == Opcode.INVOKE_VIRTUAL &&
                (ins as? ReferenceInstruction)?.reference?.let { ref ->
                    ref is MethodReference &&
                        ref.definingClass == HEADER_BEHAVIOR &&
                        ref.name == "canDragView" &&
                        ref.parameterTypes == listOf("Landroid/view/View;") &&
                        ref.returnType == "Z"
                } == true
        }
        val boundsIdx = canDragIdx + 3
        if (canDragIdx >= 0 && boundsIdx + 2 < insns.size) {
            val canDrag = insns[canDragIdx] as? FiveRegisterInstruction
            val move1 = insns[canDragIdx + 1] as? OneRegisterInstruction
            val branch1 = insns[canDragIdx + 2] as? OffsetInstruction
            val bounds = insns[boundsIdx] as? FiveRegisterInstruction
            val move2 = insns[boundsIdx + 1] as? OneRegisterInstruction
            val branch2 = insns[boundsIdx + 2] as? OffsetInstruction
            val boundsRef = (bounds as? ReferenceInstruction)?.reference as? MethodReference
            if (canDrag != null && canDrag.registerCount == 2 &&
                move1 != null && move1.opcode == Opcode.MOVE_RESULT &&
                branch1 != null && branch1.opcode == Opcode.IF_EQZ &&
                bounds != null && bounds.registerCount == 4 &&
                boundsRef != null &&
                boundsRef.definingClass == COORDINATOR_LAYOUT &&
                boundsRef.name == "isPointInChildBounds" &&
                boundsRef.parameterTypes == listOf("Landroid/view/View;", "I", "I") &&
                boundsRef.returnType == "Z" &&
                move2 != null && move2.opcode == Opcode.MOVE_RESULT &&
                branch2 != null && branch2.opcode == Opcode.IF_EQZ &&
                branch1.codeOffset == branch2.codeOffset + 6 &&
                move1.registerA != canDrag.registerC &&
                move1.registerA != canDrag.registerD
            ) {
                method.replaceInstruction(
                    canDragIdx,
                    "invoke-virtual { v${bounds.registerC}, v${bounds.registerD}, v${bounds.registerE}, v${bounds.registerF} }, " +
                        "$COORDINATOR_LAYOUT->isPointInChildBounds(Landroid/view/View;II)Z",
                )
                method.replaceInstruction(
                    boundsIdx,
                    "invoke-virtual { v${canDrag.registerC}, v${canDrag.registerD} }, " +
                        "$HEADER_BEHAVIOR->canDragView(Landroid/view/View;)Z",
                )
            }
        }
    }

    // 2. LazyColumnItemsTransformer.transform: supply default cache window percents when LIX map is empty.
    lazyColumnTransform.matchOrNull()?.method?.let { method ->
        val insns = method.implementation?.instructions?.toList().orEmpty()
        val sgetIdx = insns.indexOfFirst { ins ->
            ins.opcode == Opcode.SGET_OBJECT &&
                (ins as? ReferenceInstruction)?.reference?.let { ref ->
                    ref is FieldReference &&
                        ref.definingClass == SDUI_INFRA_LIX &&
                        ref.name == "SDUI_LAZY_COLUMN_CACHE_WINDOW"
                } == true
        }
        if (sgetIdx >= 0) {
            val end = minOf(sgetIdx + 4, insns.size - 1)
            val invokeIdx = ((sgetIdx + 1)..end).firstOrNull { idx ->
                val ins = insns[idx]
                ins.opcode == Opcode.INVOKE_VIRTUAL &&
                    (ins as? ReferenceInstruction)?.reference?.let { ref ->
                        ref is MethodReference && ref.returnType == "Ljava/util/HashMap;"
                    } == true
            }
            if (invokeIdx != null && invokeIdx + 1 < insns.size) {
                val moveResult = insns[invokeIdx + 1] as? OneRegisterInstruction
                if (moveResult != null && moveResult.opcode == Opcode.MOVE_RESULT_OBJECT) {
                    val reg = moveResult.registerA
                    method.addInstructions(
                        invokeIdx + 2,
                        """
                            invoke-static/range { v$reg .. v$reg }, $EXT_SDUI_FILTER->defaultCacheWindow(Ljava/util/HashMap;)Ljava/util/HashMap;
                            move-result-object v$reg
                        """,
                    )
                }
            }
        }
    }
}

/**
 * Base of every other patch: bundles the extension, adds the Loki Patches entry points (a row in the "Me"
 * panel, a launcher shortcut) and lets the extension follow SduiFragment's lifecycle for the download button.
 */
val settingsPatch = bytecodePatch {
    dependsOn(extensionActivitiesManifestPatch)

    extendWith("extensions/extension.mpe")

    execute {
        applySmoothScrollHooks()
        // The extension reports this as its own version (About screen, update check).
        exactMethod(EXT_SETTINGS, "patchesVersion", "Ljava/lang/String;", emptyList()).method.addInstructions(
            0,
            "const-string v0, \"${bundleVersion()}\"\nreturn-object v0",
        )

        // Shortcut registration and the "What's new" prompt hang off the main activity alone, so they keep
        // working when a LinkedIn update moves the Me panel or the SDUI classes.
        mainActivityCreate.method.addInstruction(
            0,
            "invoke-static/range { p0 .. p0 }, $EXT_SHORTCUT->onMainActivityCreated(Landroid/app/Activity;)V",
        )

        // The extension appends its row to whatever list the transformer hands back...
        mePanelRows.method.filterObjectReturns("$EXT_NAV_PANEL->addSettingsItem(Ljava/lang/Object;)Ljava/util/AbstractList;")
        // ...and takes over that row's click once the presenter has set LinkedIn's listener.
        mePanelSectionBind.method.callOnVoidReturns("$EXT_NAV_PANEL->onSectionBind(Ljava/lang/Object;)V")

        val fragmentHooks = listOf(
            Triple("onResume", emptyList(), "{ p0 .. p0 }, $EXT_SDUI_MEDIA->onFragmentResumed(Ljava/lang/Object;)V"),
            Triple("onPause", emptyList(), "{ p0 .. p0 }, $EXT_SDUI_MEDIA->onFragmentPaused(Ljava/lang/Object;)V"),
            Triple("onHiddenChanged", listOf("Z"), "{ p0 .. p1 }, $EXT_SDUI_MEDIA->onFragmentHiddenChanged(Ljava/lang/Object;Z)V"),
        )
        for ((callback, params, call) in fragmentHooks) {
            exactMethod(LI_SDUI_FRAGMENT, callback, "V", params).method.addInstruction(0, "invoke-static/range $call")
        }
    }
}

/**
 * The single funnel of server driven UI: each Component is turned into a view model here, and a null result
 * already means "draw nothing". Matched loosely on the trailing parameters, which are obfuscated types.
 */
private val sduiTransform = Fingerprint(
    definingClass = "Lcom/linkedin/sdui/transformer/impl/ComponentTransformer;",
    name = "doTransform",
    parameters = listOf(LI_COMPONENT, "L", "L", "L", "Z", "Z"),
)

/** Gives the extension two say-sos over every SDUI component: rewrite it, then optionally drop it. */
val sduiComponentFilterPatch = bytecodePatch {
    dependsOn(settingsPatch)

    execute {
        with(sduiTransform.method) {
            // Nothing is stored in the locals yet at offset 0, so v0 is free to use.
            val dropIfHidden = listOf(
                "invoke-static/range { p1 .. p1 }, $EXT_SDUI_FILTER->shouldHide(Ljava/lang/Object;)Z",
                "move-result v0",
                "if-eqz v0, :show",
                "const/4 v0, 0x0",
                "return-object v0",
            )
            addInstructionsWithLabels(0, dropIfHidden.joinToString("\n"), ExternalLabel("show", getInstruction(0)))

            // Placed ahead of the check above, so the filter sees the edited component (extra ⋯ menu rows).
            val rewrite = listOf(
                "invoke-static/range { p1 .. p1 }, $EXT_SDUI_FILTER->rewrite(Ljava/lang/Object;)Ljava/lang/Object;",
                "move-result-object p1",
                "check-cast p1, $LI_COMPONENT",
            )
            addInstructions(0, rewrite.joinToString("\n"))
        }
    }
}

/**
 * Version string the build stamps into the .mpp manifest, found by the bundle's "Name" attribute among all
 * manifests on the class path. "dev" when there is none (or it carries no Version).
 */
fun bundleVersion(): String {
    val manifests = object {}.javaClass.classLoader.getResources("META-INF/MANIFEST.MF")
    while (manifests.hasMoreElements()) {
        val main = manifests.nextElement().openStream().use { java.util.jar.Manifest(it).mainAttributes }
        if (main.getValue("Name") != "Loki Patches") continue
        return main.getValue("Version") ?: "dev"
    }
    return "dev"
}

/** Lets the extension know a feature was patched in: `Settings.<flag>()` now always answers true. */
fun BytecodePatchContext.markIncluded(method: String) {
    exactMethod(EXT_SETTINGS, method, "Z", emptyList()).method.addInstructions(0, "const/4 v0, 0x1\nreturn v0")
}
