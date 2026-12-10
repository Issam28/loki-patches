/*
 * Copyright (C) 2026 Lokesh Sparrow
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.linkedin.extension;

import java.lang.reflect.Field;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Field access for LinkedIn's Pegasus models.
 *
 * <p>Those classes ship inside the app, so the extension cannot link against them. Their field
 * names are stable across releases, which makes lookup by name the cheapest option; the result is
 * remembered per class in a two-level map so lookups allocate zero strings.
 */
final class Reflect {
    private static final Object MISSING = new Object();
    private static final ConcurrentHashMap<Class<?>, ConcurrentHashMap<String, Object>> LOOKUP =
            new ConcurrentHashMap<>();

    private Reflect() {
    }

    /** The value of {@code name} on the object (or a superclass), or null if there is no such field. */
    static Object get(Object target, String name) {
        if (target == null) return null;
        Field handle = field(target.getClass(), name);
        if (handle == null) return null;
        try {
            return handle.get(target);
        } catch (IllegalAccessException unreachable) {
            // setAccessible(true) was already applied, so this cannot normally happen.
            return null;
        }
    }

    /** The same field as a writable handle, or null when this build has no field of that name. */
    static Field field(Class<?> type, String name) {
        ConcurrentHashMap<String, Object> byName = LOOKUP.get(type);
        if (byName == null) {
            ConcurrentHashMap<String, Object> created = new ConcurrentHashMap<>();
            ConcurrentHashMap<String, Object> existing = LOOKUP.putIfAbsent(type, created);
            byName = existing != null ? existing : created;
        }
        Object cached = byName.get(name);
        if (cached == null) {
            Field found = locate(type, name);
            cached = found != null ? found : MISSING;
            Object raced = byName.putIfAbsent(name, cached);
            if (raced != null) cached = raced;
        }
        return cached == MISSING ? null : (Field) cached;
    }

    /** Searches the class and then its superclasses; Object is skipped, nothing is declared there. */
    private static Field locate(Class<?> type, String name) {
        Class<?> current = type;
        while (current != null && current != Object.class) {
            try {
                Field declared = current.getDeclaredField(name);
                declared.setAccessible(true);
                return declared;
            } catch (NoSuchFieldException notHere) {
                current = current.getSuperclass();
            }
        }
        return null;
    }

    /** Numeric field value as an int; anything else counts as 0. */
    static int asInt(Object value) {
        if (!(value instanceof Number)) return 0;
        return ((Number) value).intValue();
    }
}
