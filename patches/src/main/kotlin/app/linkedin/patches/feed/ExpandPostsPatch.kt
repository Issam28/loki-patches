/*
 * Copyright (C) 2026 Lokesh Sparrow
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.linkedin.patches.feed

import app.linkedin.patches.shared.Constants.COMPATIBILITY_LINKEDIN
import app.linkedin.patches.shared.Constants.EXTENSION_PACKAGE
import app.linkedin.patches.shared.markIncluded
import app.linkedin.patches.shared.settingsPatch
import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.patch.bytecodePatch

private const val STATE = "Lcom/linkedin/sdui/viewdata/text/ExpansionBehaviorState;"

/** ExpandableTextState(initialText, ellipsis, collapsedText, maxLines, onlyWhenNecessary, ExpansionBehaviorState, ...). */
private val expandableTextState = Fingerprint(
    definingClass = "Lcom/linkedin/android/infra/sdui/components/text/expandableText/ExpandableTextState;",
    name = "<init>",
    custom = { method, _ -> method.parameterTypes.any { it.toString() == STATE } },
)

@Suppress("unused")
val expandPostsPatch = bytecodePatch(
    name = "Expand posts",
    description = "Adds a switch (off by default) that opens long posts already expanded.",
    default = true
) {
    category("Feed")
    compatibleWith(COMPATIBILITY_LINKEDIN)
    dependsOn(settingsPatch)

    execute {
        markIncluded("isExpandPostsIncluded")

        expandableTextState.method.apply {
            var stateReg = 1 // p0 is `this`
            for (param in parameterTypes) {
                if (param.toString() == STATE) break
                stateReg += if (param[0] == 'J' || param[0] == 'D') 2 else 1
            }
            // The range form keeps the parameter safe when it sits above v15.
            addInstructions(
                0,
                """
                    invoke-static/range { p$stateReg .. p$stateReg }, $EXTENSION_PACKAGE/ExpandPostsPatch;->initialState(Ljava/lang/Object;)Ljava/lang/Object;
                    move-result-object p$stateReg
                    check-cast p$stateReg, $STATE
                """
            )
        }
    }
}
