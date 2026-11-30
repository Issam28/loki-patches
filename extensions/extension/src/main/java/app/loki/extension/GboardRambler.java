/*
 * Copyright (C) 2026 Lokesh Sparrow
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.loki.extension;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;

import java.lang.reflect.Field;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Gboard: stops Rambler after the user has said nothing for a chosen number of seconds.
 *
 * Gboard calls the voice manager on every piece of text Rambler hears. Each call restarts a Loki countdown; when it
 * runs out, Gboard's own voice time-out runs, the same one that ends standard voice typing after a pause. A new
 * session cancels a countdown left from the last one.
 */
public final class GboardRambler {
    /** Seconds of silence before Rambler stops; 0 = never (Gboard's own behaviour). */
    public static final String SECONDS = "gboard_rambler_stop";
    public static final int[] CHOICES = {0, 3, 5, 10, 20};

    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static Runnable pending;

    private GboardRambler() {}

    public static int seconds(Context context) {
        return context == null ? 0 : LokiPrefs.store(context).getInt(SECONDS, 0);
    }

    public static void setSeconds(Context context, int seconds) {
        LokiPrefs.store(context).edit().putInt(SECONDS, seconds).apply();
    }

    public static String label(int seconds) {
        return seconds <= 0 ? "Off" : seconds + " seconds of silence";
    }

    /** A voice session started: forget any countdown from the one before. */
    public static synchronized void started() {
        if (pending != null) MAIN.removeCallbacks(pending);
        pending = null;
        logged = 0;
        floor = -1f;
    }

    /** How far above the room's own noise a level must be to count as talking. */
    static final int ABOVE_NOISE = 18;
    private static int logged;
    private static float floor = -1f;

    /**
     * Rambler's voice level (0-100), sent about 16 times a second while it listens. Rooms are never silent: a quiet
     * room on a phone reads 20-35. So the room's noise floor is learned as the session runs (it drops straight to a
     * quieter level and creeps up slowly), and only a level clearly above it counts as talking. Talking restarts the
     * countdown; anything else lets it run. The first level of a session starts it.
     */
    public static synchronized void level(Object timer, boolean rambler, int level) {
        try {
            if (!rambler) return;
            if (level > 0) {
                if (floor < 0 || level < floor) floor = level;
                else floor += 0.15f; // about 2.5 a second, so a long burst of speech cannot become "noise"
            }
            boolean talking = floor >= 0 && level >= floor + ABOVE_NOISE;
            if (logged < 400 && (logged < 30 || logged % 16 == 0)) {
                LokiLog.debug("gboard rambler level " + level + " floor " + (int) floor + (talking ? " talking" : ""));
            }
            logged++;
            if (talking || pending == null) heard(timer, true);
        } catch (Throwable error) {
            LokiLog.error(null, "Rambler auto-stop failed", error);
        }
    }

    /** Rambler heard something; {@code timer} is Gboard's voice time-out, {@code rambler} whether Rambler is on. */
    public static synchronized void heard(final Object timer, boolean rambler) {
        try {
            if (!rambler || !(timer instanceof Runnable)) return;
            int seconds = seconds(LokiLog.application());
            if (seconds <= 0) return;
            if (pending != null) MAIN.removeCallbacks(pending);
            final Runnable[] self = new Runnable[1];
            self[0] = () -> {
                synchronized (GboardRambler.class) {
                    if (pending != self[0]) return;
                    pending = null;
                }
                // Rambler does not always arm Gboard's own time-out, so fire it either way; if the microphone is
                // already closed, Gboard just notes that there is nothing to stop.
                LokiLog.debug("gboard rambler stopped after " + seconds + " s of silence (time-out "
                        + (running(timer) ? "armed" : "idle") + ")");
                // Gboard runs its time-out on a background thread; do the same.
                new Thread((Runnable) timer, "loki-rambler-stop").start();
            };
            pending = self[0];
            MAIN.postDelayed(pending, seconds * 1000L);
        } catch (Throwable error) {
            LokiLog.error(null, "Rambler auto-stop failed", error);
        }
    }

    /** The time-out keeps one AtomicBoolean: true while a session is listening. */
    private static boolean running(Object timer) {
        try {
            for (Field field : timer.getClass().getDeclaredFields()) {
                if (field.getType() != AtomicBoolean.class) continue;
                field.setAccessible(true);
                return ((AtomicBoolean) field.get(timer)).get();
            }
        } catch (Throwable ignored) {
        }
        return true;
    }
}
