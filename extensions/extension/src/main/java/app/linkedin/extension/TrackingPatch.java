/*
 * Copyright (C) 2026 Lokesh Sparrow
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.linkedin.extension;

import java.util.concurrent.atomic.AtomicInteger;

/**
 * Analytics and telemetry blocking across LinkedIn's legacy TFE queue, gRPC REST-proxy tracking,
 * event observability telemetry, sensor metrics, ad-ID uploads, and their background WorkManager jobs.
 */
@SuppressWarnings("unused")
public final class TrackingPatch {
    /** Metrics arrive in bursts, so only every Nth blocked one is worth a log line. */
    private static final int LOG_ONE_IN = 50;

    private static final AtomicInteger BLOCKED_COUNT = new AtomicInteger();

    public static boolean blockTracking() {
        if (!Settings.blockTracking()) return false;
        if (Settings.debug()) {
            int count = BLOCKED_COUNT.incrementAndGet();
            // 1st, 51st, 101st ... blocked metric: enough to see the hook working without flooding.
            if (count % LOG_ONE_IN == 1) Settings.debugLog("tracking events blocked: " + count);
        }
        return true;
    }
}
