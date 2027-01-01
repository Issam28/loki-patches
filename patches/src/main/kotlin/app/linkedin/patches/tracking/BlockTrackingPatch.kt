/*
 * Copyright (C) 2026 Lokesh Sparrow
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.linkedin.patches.tracking

import app.linkedin.patches.shared.Constants.COMPATIBILITY_LINKEDIN
import app.linkedin.patches.shared.Constants.EXTENSION_PACKAGE
import app.linkedin.patches.shared.markIncluded
import app.linkedin.patches.shared.settingsPatch
import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructionsWithLabels
import app.morphe.patcher.extensions.InstructionExtensions.getInstruction
import app.morphe.patcher.patch.bytecodePatch
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod
import app.morphe.patcher.util.smali.ExternalLabel
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.iface.ClassDef

/** MetricQueue.queueMetric(IMetricAdapter, Tracker, CustomTrackingEventBuilder, CopyOnWriteArraySet). */
private val metricQueueInsert = Fingerprint(
    definingClass = "Lcom/linkedin/android/litrackinglib/network/MetricQueue;",
    name = "queueMetric",
    returnType = "V",
    parameters = listOf("L", "L", "L", "Ljava/util/concurrent/CopyOnWriteArraySet;"),
)

private const val WORKER_RESULT = "Landroidx/work/ListenableWorker\$Result;"
private const val WORKER_SUCCESS = "Landroidx/work/ListenableWorker\$Result\$Success;"

/**
 * Void analytics/telemetry entry points across LinkedIn's legacy TFE queue, gRPC REST-proxy tracking,
 * event observability telemetry, ad-ID uploader, and sensor metrics. Matched optionally by class/name so
 * older or newer LinkedIn builds skip cleanly if a pipeline is absent or renamed.
 */
private val VOID_TRACKING_HOOKS: Map<String, Set<String>> = mapOf(
    "Lcom/linkedin/android/litrackinglib/network/MetricQueue;" to setOf("sendViaTfe"),
    "Lcom/linkedin/android/litrackinglib/network/PeriodicSyncEventQueueService;" to setOf("sendEvent"),
    "Lcom/linkedin/android/litrackinglib/metric/Tracker;" to setOf(
        "flushQueue",
        "setUpAdsTracking",
        "sendProtoNavigationEvent",
        "sendViaLiTracker",
    ),
    "Lcom/linkedin/tracking/grpc/extensions/LiTrackerExtensionKt;" to setOf(
        "sendEvent",
        "sendGenericActionEventInProto",
        "sendGenericImpressionEventInProto",
    ),
    "Lcom/linkedin/tracking/grpc/transport/restproxy/RestTransportRouter;" to setOf(
        "routeEventRequest",
        "forceFlush",
    ),
    "Lcom/linkedin/tracking/grpc/transport/restproxy/ForegroundEventFlusher;" to setOf("drainBatch"),
    "Lcom/linkedin/tracking/grpc/transport/restproxy/worker/WorkManagerUtils;" to setOf(
        "scheduleJob",
        "enqueueOneTimeWork",
        "enqueuePeriodicWork",
    ),
    "Lcom/linkedin/lieventobservability/persitence/EventMetadataStoreManager;" to setOf("recordReceivedEvent"),
    "Lcom/linkedin/lieventobservability/sync/TelemetryFlushScheduler;" to setOf("onEventRecorded"),
    "Lcom/linkedin/lieventobservability/sync/TelemetryObserveRunner;" to setOf("drainBatches"),
    "Lcom/linkedin/lieventobservability/sync/TelemetryTransportJobsManager;" to setOf("enqueueDrain"),
    "Lcom/linkedin/android/tracking/sensor/MetricsSensor;" to setOf(
        "incrementCounter",
        "startPeriodicUploadToNetwork",
    ),
)

/**
 * Base CoroutineWorker for LinkedIn's On-Device Ads Attribution workers (AdsOptimizationWorker,
 * ReportingWorker, WebsiteActionWorker, DBCleanupWorker). Returning Result.Success() from its shared
 * consent gate neutralizes all of them cleanly without breaking coroutine completion.
 */
private const val ADS_CONSENTED_WORKER =
    "Lcom/linkedin/android/ads/attribution/impl/worker/ConsentedWorker;"

/**
 * WorkManager workers whose sole purpose is uploading queued tracking, telemetry, sensor, or disk-usage
 * metrics. Returning Result.Success() immediately avoids disk/network work and prevents backoff retry loops
 * for jobs that were already persisted in WorkManager before Block tracking was enabled.
 */
private val TRACKING_WORKER_CLASSES: Set<String> = setOf(
    "Lcom/linkedin/android/litrackinglib/network/SendTrackingEventWorker;",
    "Lcom/linkedin/android/litrackingcomponents/tracking/TrackingEventWorker;",
    "Lcom/linkedin/tracking/grpc/transport/restproxy/worker/RestProxyWorker;",
    "Lcom/linkedin/lieventobservability/sync/TelemetryFlushTickerWorker;",
    "Lcom/linkedin/lieventobservability/sync/TelemetryObserveWorker;",
    "Lcom/linkedin/android/tracking/sensor/SensorMetricTapeWorker;",
    "Lcom/linkedin/android/diskusage/DiskUsageReporter;",
)

private fun MutableMethod.hasFreeLocal(): Boolean {
    val impl = implementation ?: return false
    var params = if (AccessFlags.STATIC.isSet(accessFlags)) 0 else 1
    for (p in parameterTypes) {
        val c = p[0]
        params += if (c == 'J' || c == 'D') 2 else 1
    }
    return impl.registerCount > params
}

private fun MutableMethod.shortCircuitVoid() {
    if (!hasFreeLocal()) return
    addInstructionsWithLabels(
        0,
        """
            invoke-static { }, $EXTENSION_PACKAGE/TrackingPatch;->blockTracking()Z
            move-result v0
            if-eqz v0, :keep_tracking
            return-void
        """,
        ExternalLabel("keep_tracking", getInstruction(0)),
    )
}

private fun MutableMethod.shortCircuitWorkerSuccess() {
    if (!hasFreeLocal()) return
    addInstructionsWithLabels(
        0,
        """
            invoke-static { }, $EXTENSION_PACKAGE/TrackingPatch;->blockTracking()Z
            move-result v0
            if-eqz v0, :keep_tracking
            new-instance v0, $WORKER_SUCCESS
            invoke-direct { v0 }, $WORKER_SUCCESS-><init>()V
            return-object v0
        """,
        ExternalLabel("keep_tracking", getInstruction(0)),
    )
}

@Suppress("unused")
val blockTrackingPatch = bytecodePatch(
    name = "Block tracking",
    description = "Adds a switch (off by default) that blocks LinkedIn analytics, gRPC tracking, telemetry, sensor metrics, and ad ID uploads.",
    default = true
) {
    category("Privacy")
    compatibleWith(COMPATIBILITY_LINKEDIN)
    dependsOn(settingsPatch)

    execute {
        markIncluded("isBlockTrackingIncluded")

        // Core funnel; required so patching fails loudly if LinkedIn drops the main queue signature.
        metricQueueInsert.method.shortCircuitVoid()

        // Single pass over dex classes to hook all optional modern tracking pipelines and workers.
        val voidTargets = mutableListOf<ClassDef>()
        val workerTargets = mutableListOf<ClassDef>()
        var adsConsentedWorker: ClassDef? = null
        var hasWorkerSuccess = false
        classDefForEach { classDef ->
            val type = classDef.type
            if (type == WORKER_SUCCESS) {
                hasWorkerSuccess = classDef.methods.any { it.name == "<init>" && it.parameterTypes.isEmpty() }
            }
            if (type in VOID_TRACKING_HOOKS) voidTargets += classDef
            if (type in TRACKING_WORKER_CLASSES) workerTargets += classDef
            if (type == ADS_CONSENTED_WORKER) adsConsentedWorker = classDef
        }

        for (classDef in voidTargets) {
            val wanted = VOID_TRACKING_HOOKS[classDef.type] ?: continue
            val mutable = mutableClassDefBy(classDef)
            for (method in mutable.methods) {
                if (method.name in wanted && method.returnType == "V") {
                    method.shortCircuitVoid()
                }
            }
        }

        if (hasWorkerSuccess) {
            for (classDef in workerTargets) {
                val mutable = mutableClassDefBy(classDef)
                for (method in mutable.methods) {
                    if (method.name == "doWork" && method.parameterTypes.isEmpty() && method.returnType == WORKER_RESULT) {
                        method.shortCircuitWorkerSuccess()
                    }
                }
            }
            adsConsentedWorker?.let { classDef ->
                val mutable = mutableClassDefBy(classDef)
                for (method in mutable.methods) {
                    if (method.name == "checkAuthAndConsentAndDoWork" && method.returnType == "Ljava/lang/Object;") {
                        method.shortCircuitWorkerSuccess()
                    }
                }
            }
        }
    }
}
