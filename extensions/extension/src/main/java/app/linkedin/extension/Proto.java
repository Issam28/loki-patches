/*
 * Copyright (C) 2026 Lokesh Sparrow
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.linkedin.extension;

import java.lang.reflect.Method;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Reads LinkedIn's SDUI protobuf-lite messages through their generated getters.
 *
 * <p>Those classes ship with the app, so they cannot be imported; their getter names are stable
 * though, which makes a cached reflective lookup the cheapest way in. Every method here treats a
 * missing getter and a throwing getter the same: no value.
 */
final class Proto {
    private static final Object MISSING = new Object();
    /** Two-level cache keyed by class then getter name, avoiding per-call String allocations. */
    private static final ConcurrentHashMap<Class<?>, ConcurrentHashMap<String, Object>> GETTERS =
            new ConcurrentHashMap<>();

    private Proto() {
    }

    /** Result of a no-argument getter, or null when it is missing, throws, or the object is null. */
    static Object call(Object message, String getter) {
        if (message == null) return null;
        Class<?> type = message.getClass();
        ConcurrentHashMap<String, Object> byName = GETTERS.get(type);
        if (byName == null) {
            ConcurrentHashMap<String, Object> created = new ConcurrentHashMap<>();
            ConcurrentHashMap<String, Object> existing = GETTERS.putIfAbsent(type, created);
            byName = existing != null ? existing : created;
        }
        Object cached = byName.get(getter);
        if (cached == null) {
            Method found = find(type, getter);
            cached = found != null ? found : MISSING;
            Object raced = byName.putIfAbsent(getter, cached);
            if (raced != null) cached = raced;
        }
        if (cached == MISSING) return null;
        try {
            return ((Method) cached).invoke(message);
        } catch (Throwable unmappable) {
            // Generated getters do not throw, but a patched or newer build might.
            return null;
        }
    }

    private static Method find(Class<?> type, String getter) {
        try {
            return type.getMethod(getter);
        } catch (NoSuchMethodException renamed) {
            return null;
        }
    }

    /** A boolean getter such as hasTitle(): only a literal Boolean.TRUE counts as true. */
    static boolean is(Object message, String getter) {
        Object value = call(message, getter);
        return Boolean.TRUE.equals(value);
    }

    /** A string getter, with "" for a missing or non-string value. */
    static String string(Object message, String getter) {
        Object value = call(message, getter);
        if (!(value instanceof String)) return "";
        return (String) value;
    }
}
