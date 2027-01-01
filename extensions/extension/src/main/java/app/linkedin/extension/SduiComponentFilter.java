/*
 * Copyright (C) 2026 Lokesh Sparrow
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.linkedin.extension;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Called for every component the server sent before LinkedIn renders it. Answering true makes the
 * transformer drop the component, which is exactly what it already does for the parts it does not draw,
 * so a hidden component never reaches a layout.
 *
 * Every check runs on the component's own bytes and on the names LinkedIn attached to it, never on
 * on-screen text: the app is used in many languages, and the payload is the one thing that stays the same.
 * The names used here were collected from real payloads of the supported app versions.
 */
@SuppressWarnings("unused")
public final class SduiComponentFilter {

    /** Prefixes of the screens whose payloads carry downloadable media (viewers, profile photo, banner). */
    private static final String MEDIA_SCREENS = "com.linkedin.sdui.impl.mediaproduct.screens.";
    private static final String PROFILE_MEDIA_SCREENS = "com.linkedin.sdui.impl.profile.destinations.";

    /** Field numbers of proto.sdui.components.core.Component, used by the diagnostic outline. */
    private static final int FIELD_VIEW_TRACKING = 26;
    private static final int FIELD_TRIGGERS = 25;
    private static final int FIELD_COMPACT_DATA = 35;
    private static final int FIELD_DISPLAYED = 40;

    /** Nesting limits of the outline, so a deeply nested payload cannot blow the stack. */
    private static final int MAX_OUTLINE_DEPTH = 40;
    private static final int MAX_CONTAINER_HOPS = 8;
    private static final int MAX_DESCRIBED_BYTES = 120;

    /** Words that mark an assistant or prompt card when they are a whole part of a view name. */
    private static final Set<String> AI_WORDS =
            new HashSet<>(Arrays.asList("ai", "genai", "gai", "llm", "copilot", "assistant", "aigc"));

    /**
     * View names already written to the log. Capped: a report only needs a sample of what a user sees, and
     * an uncapped set would grow for the whole session.
     */
    private static final int MAX_LOGGED_NAMES = 500;
    private static final Set<String> loggedNames = ConcurrentHashMap.newKeySet();

    /** Largest component already outlined per viewer screen, so each screen's root lands in the report once. */
    private static final Map<String, Integer> outlinedSizes = new ConcurrentHashMap<>();

    // Cached reflection handles for the hot SDUI Component path: resolved once per class so
    // ComponentTransformer.doTransform pays neither String concatenation nor map lookups per component.
    private static volatile Class<?> componentClass;
    private static volatile Method mHasViewTracking;
    private static volatile Method mGetViewTracking;
    private static volatile Method mGetObservabilityViewName;
    private static volatile Method mHasCompactData;
    private static volatile Method mGetCompactData;
    private static volatile Method mGetSerializedSize;
    private static volatile Method mToByteArray;
    private static volatile Method mParseFrom;

    private static volatile Class<?> trackingClass;
    private static volatile Method mGetViewName;
    private static volatile Method mGetEntityUrn;
    private static volatile Method mGetMetadataList;

    private static volatile Class<?> metadataClass;
    private static volatile Method mHasSponsoredData;

    private static volatile Class<?> compactAnyClass;
    private static volatile Method mGetPayload;

    private static volatile boolean byteStringResolved;
    private static volatile Method mByteStringSize;
    private static volatile Method mByteStringToByteArray;
    private static volatile Class<?> literalByteStringClass;
    private static volatile Field fLiteralBytes;
    private static volatile Class<?> boundedByteStringClass;
    private static volatile Field fBoundedOffset;
    private static volatile Field fBoundedLength;

    /**
     * Fallback pixel-based Compose LazyColumn prefetch window (65% viewport ahead, 30% behind) used when
     * LinkedIn's SDUI_LAZY_COLUMN_CACHE_WINDOW LIX map is empty. Unlike the default 1-item prefetcher, this
     * keeps prefetching past 0px filtered posts so upcoming posts compose off-frame without over-retaining
     * offscreen SDUI subtrees and bitmaps in RAM.
     * Treated as read-only by LazyColumnItemsTransformer.transform (only isEmpty/get are called).
     */
    private static final HashMap<String, Integer> DEFAULT_CACHE_WINDOW = new HashMap<>(4);

    static {
        DEFAULT_CACHE_WINDOW.put("ahead", 65);
        DEFAULT_CACHE_WINDOW.put("behind", 30);
    }

    /** Returns LinkedIn's configured cache-window map when present, otherwise {@link #DEFAULT_CACHE_WINDOW}. */
    public static HashMap<String, Integer> defaultCacheWindow(HashMap<String, Integer> lixMap) {
        return (lixMap != null && !lixMap.isEmpty()) ? lixMap : DEFAULT_CACHE_WINDOW;
    }

    private SduiComponentFilter() {
    }

    // region Entry points

    /**
     * Runs before the hide decision and may return an edited copy of the component: the Loki items added to a
     * post's ⋯ menu, and the media viewers' tap to hide.
     *
     * <p>Gates both rewrites on cheap metadata and zero-copy {@code compactData.payload_} scans so normal
     * feed components never invoke {@code MessageLite.toByteArray()}.
     */
    public static Object rewrite(Object component) {
        if (component == null) return null;
        boolean tapToHide = Settings.viewerTapToHide();
        boolean postMenu = Settings.postMenu();
        if (!tapToHide && !postMenu) return component;
        Facts facts = null;
        if (tapToHide) {
            try {
                facts = new Facts(component);
                if (ViewerChrome.CONTAINER.equals(facts.name) && ViewerChrome.isVideoSource(facts.screen())) {
                    Object rewritten = ViewerChrome.rewrite(component, facts.name, facts.screen(), facts.bytes());
                    if (rewritten != component) {
                        component = rewritten;
                        facts = null;
                    }
                }
            } catch (Throwable t) {
                Diagnostics.error("viewer rewrite failed", t);
            }
        }
        if (!postMenu) return component;
        try {
            // The menu works on the component the viewer rewrite just returned, not on the original one.
            if (facts == null) facts = new Facts(component);
            if (facts.compactContainsAscii(PostMenu.TEMPLATE)
                    && (PostMenu.PAGE.equals(facts.name) || facts.compactContainsAscii(PostMenu.PAGE))
                    && !facts.compactContainsAscii(PostMenu.SCHEME_PREFIX)) {
                return PostMenu.inject(component, facts.bytes());
            }
        } catch (Throwable t) {
            Diagnostics.error("post menu failed", t);
        }
        return component;
    }

    /** Parses an edited component protobuf using the cached {@code parseFrom(byte[])} method. */
    static Object parseComponent(Object templateComponent, byte[] edited) {
        if (templateComponent == null || edited == null) return null;
        ensureComponentMethods(templateComponent.getClass());
        Method parseFrom = mParseFrom;
        if (parseFrom == null) return null;
        try {
            return parseFrom.invoke(null, (Object) edited);
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** The serialized component, or null when LinkedIn's model cannot produce one. */
    private static byte[] payloadOf(Object component) {
        if (component == null) return null;
        ensureComponentMethods(component.getClass());
        Object value = invoke(mToByteArray, component);
        return value instanceof byte[] ? (byte[]) value : null;
    }

    /** True when the component must not be drawn. Never throws: a payload it cannot read stays visible. */
    public static boolean shouldHide(Object component) {
        if (component == null) return false;
        try {
            boolean debug = Settings.debug();
            if (!debug && !Settings.hideGames() && !Settings.downloadMedia()) {
                ensureComponentMethods(component.getClass());
                if (!Boolean.TRUE.equals(invoke(mHasViewTracking, component))) return false;
            }
            Facts facts = new Facts(component);
            if (debug) reportWhatWasSeen(facts);
            String reason = whyHide(facts);
            if (reason == null) return false;
            if (debug) Settings.debugLog("hide " + reason);
            return true;
        } catch (Throwable t) {
            Diagnostics.error("shouldHide failed", t);
            return false;
        }
    }

    // endregion

    // region The decision

    /** The reason to hide [facts], or null to keep the component. Cheap, general rules run first. */
    private static String whyHide(Facts facts) {
        String name = facts.name;

        if (!name.isEmpty()) {
            if (Settings.hideAi() && isAssistantCard(name)) return "ai: " + name;
            if (Settings.hideGames() && isGameCard(name) && !facts.onMorePage()) return "games: " + name;

            ExactRule exact = EXACT.get(name);
            if (exact != null) return exact.apply(facts);

            // Premium upsell cards carry the word in their name, except where the same parts wrap real content.
            if (Settings.hidePremium() && name.contains("upsell") && !isViewerListWrapper(name)) {
                return "premium upsell: " + name;
            }
        } else if (Settings.hideGames() && isPuzzleHeading(facts) && !facts.onMorePage()) {
            // The heading over the game cards has no view name at all, so only its text can identify it.
            return "games heading";
        }

        if (Settings.downloadMedia()) {
            String screen = facts.screen();
            if (isMediaScreen(screen)) {
                offerMedia(facts.scan(), screen, screen.startsWith(PROFILE_MEDIA_SCREENS));
            }
        }
        return null;
    }

    /** A rule for one exact view name: the reason to hide it, or null to keep it. */
    private interface ExactRule {
        String apply(Facts facts);
    }

    private static final Map<String, ExactRule> EXACT = new HashMap<>();

    static {
        EXACT.put("multiphoto-viewer", facts -> {
            offerMedia(facts.scan(), facts.name, false);
            return null;
        });
        EXACT.put("feed-full-update", facts -> {
            String reason = hideFeedUpdate(facts);
            if (reason == null && Settings.postMenu()) facts.rememberPost();
            return reason;
        });
        EXACT.put("job-card", facts -> hidePromotedJob(facts));
        EXACT.put("job-search-job-card", facts -> hidePromotedJob(facts));
        EXACT.put("job-carousel-card", facts -> hidePromotedJob(facts));
        EXACT.put("recommended-jobs-carousel-card", facts -> hidePromotedJob(facts));
        // The rows of the More page. Each carries its own view name, so one can go without the others.
        EXACT.put("nav-more-games", facts -> flag(Settings.hideMoreRow(Settings.HIDE_MORE_GAMES), "more: puzzle games"));
        EXACT.put("nav-more-grow", facts -> flag(Settings.hideMoreRow(Settings.HIDE_MORE_DASHBOARD), "more: dashboard"));
        EXACT.put("nav-more-groups", facts -> flag(Settings.hideMoreRow(Settings.HIDE_MORE_GROUPS), "more: groups"));
        EXACT.put("nav-more-events", facts -> flag(Settings.hideMoreRow(Settings.HIDE_MORE_EVENTS), "more: events"));
        EXACT.put("nav-more-newsletters", facts -> flag(Settings.hideMoreRow(Settings.HIDE_MORE_NEWSLETTERS), "more: newsletters"));
        EXACT.put("feed-reaction-count", facts -> focusedCount(facts.name));
        EXACT.put("feed-comment-count", facts -> focusedCount(facts.name));
        EXACT.put("feed-repost-count", facts -> focusedCount(facts.name));
        EXACT.put("comment-reaction-count", facts -> focusedCount(facts.name));
        EXACT.put("feed-new-update-pill", facts -> flag(Settings.hideNewPostsPill(), "new posts pill"));
        // LinkedIn's own button, drawn only on documents the author allows to download; ours saves any document.
        EXACT.put("download-document", facts -> flag(Settings.downloadMedia(), "native document download"));
        EXACT.put("feed-see-translation", facts -> flag(Settings.hideTranslation(), "see translation"));
        // "Suggested for you" on a profile; only the variant carrying a Premium upsell is worth hiding.
        EXACT.put("profile-card-promo", facts -> flag(Settings.hidePremium()
                && facts.payloadContainsAscii("premium-upsell-card"), "profile promo"));
    }

    /** [reason] when [hide], so a rule reads as one expression and only logs what it actually does. */
    private static String flag(boolean hide, String reason) {
        return hide ? reason : null;
    }

    private static String focusedCount(String name) {
        return Settings.focusMode() ? "focus mode: " + name : null;
    }

    /**
     * A feed post. Its own view name says nothing about what it contains, so the rules look at the child
     * components embedded in the payload: their view names identify the post type in every language.
     */
    private static String hideFeedUpdate(Facts facts) {
        boolean ads = Settings.hideAds();
        if (ads && (hasSponsoredMetadata(facts.tracking)
                || facts.entityUrnContains("urn:li:sponsoredContentV2:"))) {
            return "sponsored feed update";
        }

        boolean suggested = Settings.hideSuggested();
        boolean celebrations = Settings.hideCelebrations();
        boolean jobs = Settings.hideFeedJobs();
        boolean reposts = Settings.hideReposts();
        boolean activity = Settings.hideActivityPosts();
        boolean recommendations = Settings.hideRecommendations();
        boolean videos = Settings.hideVideoPosts();
        boolean shortLinks = Settings.resolveShortLinks();
        Pattern muted = mutedWordsPattern();
        if (!(ads || suggested || celebrations || jobs || reposts || activity || recommendations || videos
                || shortLinks || muted != null)) {
            return null;
        }

        if (shortLinks && facts.payloadContainsAscii(ShortLinkResolver.PREFIX)) {
            // Resolving happens on tap, but the payload is the only place the short links are visible at all.
            for (String text : facts.scan().strings) {
                if (text.contains(ShortLinkResolver.PREFIX)) OpenLinksDirectlyPatch.prefetchShortLinks(text);
            }
        }
        if (ads && facts.payloadContainsAscii("urn:li:sponsoredContentV2:")) {
            return "sponsored feed update";
        }
        if (celebrations && facts.payloadContainsAscii("feed-celebrations-update-detail")) {
            return "celebration post";
        }
        if (jobs && facts.payloadContainsAscii("feed-job-card-entity")) {
            return "job post";
        }
        if (reposts && facts.payloadContainsAscii("feed-original-share-description")) {
            return "repost";
        }
        if (videos && facts.payloadContainsAscii("large-single-video-view")) {
            return "video post";
        }
        boolean module = (recommendations || activity) && isFollowModule(facts);
        if (recommendations && module) {
            return "recommended for you";
        }
        if (activity && !module && isActivityPost(facts)) {
            return "post from someone's activity";
        }
        if (muted != null) {
            for (String text : facts.scan().strings) {
                Matcher match = muted.matcher(text);
                if (match.find()) return "muted word: " + match.group();
            }
        }
        // The header label is a string field of its own, so it is matched whole: a post that merely talks
        // about something suggested has to stay.
        if (suggested && facts.hasExactString("Suggested", "Disarankan", "Sugg\u00e9r\u00e9")) {
            return "suggested post";
        }
        return null;
    }

    /** A job card is promoted when tracking marks it sponsored or the card carries the promoted label. */
    private static String hidePromotedJob(Facts facts) {
        if (!Settings.hidePromotedJobs()) return null;
        if (hasSponsoredMetadata(facts.tracking)) return "promoted job";
        return flag(facts.hasExactString("Promoted", "Dipromosikan", "Sponsoris\u00e9", "Promu"), "promoted job");
    }

    // endregion

    // region Recognisers

    /** Assistant and prompt cards, marked by a whole word of the view name (feed-ai-prompt, genai-...). */
    private static boolean isAssistantCard(String name) {
        int start = 0;
        int len = name.length();
        for (int i = 0; i <= len; i++) {
            if (i == len || name.charAt(i) == '-' || name.charAt(i) == '_' || name.charAt(i) == '.') {
                if (i > start && AI_WORDS.contains(name.substring(start, i))) return true;
                start = i + 1;
            }
        }
        return false;
    }

    /** LinkedIn's puzzle games: the hub (games-sdui-hub) and the cards in search (search-game-card-queens). */
    private static boolean isGameCard(String name) {
        // The More page rows (nav-more-*) have their own switches; Hide games must not touch them.
        if (name.startsWith("nav-more-")) return false;
        return name.startsWith("games-") || name.startsWith("game-") || name.contains("-game-")
                || name.endsWith("-game") || name.endsWith("-games");
    }

    /**
     * The heading above the game cards ("Today's puzzles" in search, "Wind down with a puzzle" on My
     * Network) is a small text part with no view name, so it is recognised by the word in its payload.
     * Size is checked before touching any bytes so container components are skipped without serializing.
     */
    private static boolean isPuzzleHeading(Facts facts) {
        int size = facts.payloadSize();
        if (size < 6 || size >= 4000) return false;
        return facts.payloadContainsAscii("puzzle");
    }

    /**
     * "Recommended for you": one feed item listing several people or pages to follow. It carries a call to
     * action with a follow action and two or more authors, and has no commentary of its own, while a normal
     * post has exactly one author.
     */
    private static boolean isFollowModule(Facts facts) {
        if (!facts.payloadContainsAscii("feed-call-to-action")
                || !facts.payloadContainsAscii("edge-creation-follow-action")
                || facts.payloadContainsAscii("feed-commentary")) {
            return false;
        }
        int authors = 0;
        for (String text : facts.scan().strings) {
            if (text.equals("feed-actor") && ++authors >= 2) return true;
        }
        return false;
    }

    /**
     * A post shown because somebody interacted with it ("X likes this") has a header above the author that
     * links to that person's, company's or school's page. The header comes first in the payload, so a page
     * action between the header and the author belongs to it. Structural, therefore language independent.
     */
    private static boolean isActivityPost(Facts facts) {
        if (!facts.payloadContainsAscii("feed-header")) return false;
        List<String> strings = facts.scan().strings;
        int header = strings.indexOf("feed-header");
        int author = strings.indexOf("feed-actor");
        if (header < 0 || author < header) return false;
        for (String text : strings.subList(header, author)) {
            if (text.equals("viewMember") || text.equals("viewCompany") || text.equals("viewSchool")) return true;
        }
        return false;
    }

    /**
     * "Who viewed your profile". Free accounts see their latest viewers there, and the locked rows are
     * wrapped in the interstitial upsell parts, so hiding those would empty the list itself. The small
     * Premium cards between the rows are still hidden by the generic rule.
     */
    private static boolean isViewerListWrapper(String name) {
        return name.contains("interstitial") && SduiMediaDownload.resumedScreen().contains(".premium.wvmp.");
    }

    /** viewTracking.metadata[] holds a TrackingMetadata with sponsoredData on promoted content. */
    private static boolean hasSponsoredMetadata(Object tracking) {
        if (tracking == null) return false;
        ensureTrackingMethods(tracking.getClass());
        Object metadata = invoke(mGetMetadataList, tracking);
        if (!(metadata instanceof List)) return false;
        List<?> list = (List<?>) metadata;
        for (int i = 0; i < list.size(); i++) {
            Object item = list.get(i);
            if (item == null) continue;
            ensureMetadataMethods(item.getClass());
            if (Boolean.TRUE.equals(invoke(mHasSponsoredData, item))) return true;
        }
        return false;
    }

    private static boolean isMediaScreen(String screen) {
        return screen.startsWith(MEDIA_SCREENS) || screen.startsWith(PROFILE_MEDIA_SCREENS);
    }

    private static void offerMedia(ProtoScanner scan, String source, boolean profileScreen) {
        if (!Settings.downloadMedia()) return;
        SduiMediaDownload.offer(scan, source, profileScreen);
    }

    // endregion

    // region Muted words

    private static String mutedSource;
    private static Pattern mutedPattern;

    /**
     * All muted words as one alternation of whole words and phrases, ignoring case. Cached against the
     * setting, which would otherwise be read and compiled for every post. Null when nothing is muted.
     */
    private static Pattern mutedWordsPattern() {
        String words = Settings.mutedWords();
        if (words.equals(mutedSource)) return mutedPattern;
        StringBuilder alternatives = new StringBuilder();
        for (String line : words.split("[\\n,]")) {
            String word = line.trim();
            if (word.isEmpty()) continue;
            if (alternatives.length() > 0) alternatives.append('|');
            alternatives.append(Pattern.quote(word));
        }
        mutedPattern = alternatives.length() == 0 ? null : Pattern.compile(
                "(?<![\\p{L}\\p{N}])(?:" + alternatives + ")(?![\\p{L}\\p{N}])",
                Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
        mutedSource = words;
        return mutedPattern;
    }

    // endregion

    // region Diagnostics

    /**
     * With diagnostic logging on, records each view name once, so a report shows which components a user
     * actually saw, which is how new filters are found. Names with digits are skipped because they can carry
     * a member's name or an id.
     */
    private static void reportWhatWasSeen(Facts facts) {
        logViewName(facts.name);
        outlineViewer(facts);
    }

    private static void logViewName(String name) {
        if (name.isEmpty() || !Settings.debug() || loggedNames.size() >= MAX_LOGGED_NAMES) return;
        for (int i = 0; i < name.length(); i++) {
            if (Character.isDigit(name.charAt(i))) return;
        }
        if (loggedNames.add(name)) Settings.debugLog("view " + name);
    }

    /**
     * With diagnostic logging on, dumps the component tree of the video and document viewers into the
     * report: view names, type ids, the show/hide expression (d=) and whether a component has triggers.
     * That dump is what the viewers' tap to hide is built from, so it has to stay comparable.
     */
    private static void outlineViewer(Facts facts) {
        if (!Settings.debug()) return;
        // Components carry the name of the data that built them (documentViewerScreenDataAware,
        // setupDataAndViewer, mediaCommentaryBottomSheetDataAware), not the screen's, so the resumed screen
        // is what says whether the user is in a viewer.
        String resumed = SduiMediaDownload.resumedScreen();
        if (!(resumed.endsWith(".VideoViewer") || resumed.endsWith(".DocumentViewer"))) return;
        byte[] bytes = facts.bytes();
        if (bytes == null) return;
        String key = shortName(resumed) + "/" + shortName(facts.screen());
        Integer biggest = outlinedSizes.get(key);
        if (biggest != null && biggest >= bytes.length) return;
        outlinedSizes.put(key, bytes.length);
        StringBuilder out = new StringBuilder();
        appendComponent(bytes, out, 0);
        Settings.debugLog("outline " + key + " (" + bytes.length + " bytes): " + out);
    }

    private static String shortName(String screen) {
        return screen.substring(screen.lastIndexOf('.') + 1);
    }

    /** One component as {name#type flags{child}{child}}, keeping the order of its fields. */
    private static void appendComponent(byte[] bytes, StringBuilder out, int depth) {
        List<ProtoEdit.Field> fields = ProtoEdit.parse(bytes);
        if (fields == null) return;
        String name = "";
        long type = -1;
        StringBuilder flags = new StringBuilder();
        for (ProtoEdit.Field field : fields) {
            if (field.wireType != 2) continue;
            if (field.number == FIELD_VIEW_TRACKING) {
                for (ProtoEdit.Field inner : orEmpty(ProtoEdit.parse(field.data))) {
                    if (inner.number == 1 && inner.wireType == 2) {
                        name = new String(inner.data, StandardCharsets.UTF_8);
                    }
                }
            } else if (field.number == FIELD_COMPACT_DATA) {
                type = compactType(field.data);
            } else if (field.number == FIELD_DISPLAYED) {
                flags.append(" d=").append(hexPreview(field.data));
            } else if (field.number == FIELD_TRIGGERS) {
                flags.append(" t");
            }
        }
        out.append('{').append(name.isEmpty() ? "-" : name).append('#').append(type).append(flags);
        if (depth < MAX_OUTLINE_DEPTH) {
            for (ProtoEdit.Field field : fields) {
                if (field.wireType == 2 && field.number != FIELD_VIEW_TRACKING
                        && field.number != FIELD_DISPLAYED && field.number != FIELD_TRIGGERS) {
                    appendChildren(field.data, out, depth + 1, 0);
                }
            }
        }
        out.append('}');
    }

    /** Walks a message looking for nested components, through the wrappers that hold them. */
    private static void appendChildren(byte[] bytes, StringBuilder out, int depth, int hops) {
        if (hops > MAX_CONTAINER_HOPS) return;
        List<ProtoEdit.Field> fields = ProtoEdit.parse(bytes);
        if (fields == null) return;
        for (ProtoEdit.Field field : fields) {
            if (field.wireType != 2 || field.data.length < 2) continue;
            if (looksLikeComponent(field.data)) appendComponent(field.data, out, depth);
            else appendChildren(field.data, out, depth, hops + 1);
        }
    }

    /** A component is recognised by a CompactAny (field 35) that names a real type. */
    private static boolean looksLikeComponent(byte[] bytes) {
        List<ProtoEdit.Field> fields = ProtoEdit.parse(bytes);
        if (fields == null) return false;
        for (ProtoEdit.Field field : fields) {
            if (field.number == FIELD_COMPACT_DATA && field.wireType == 2 && compactType(field.data) > 0) return true;
        }
        return false;
    }

    /** The type id in field 1 of a CompactAny, or -1 when there is none. */
    private static long compactType(byte[] compactAny) {
        for (ProtoEdit.Field field : orEmpty(ProtoEdit.parse(compactAny))) {
            if (field.number == 1 && field.wireType == 0) {
                long value = 0;
                for (int i = 0, shift = 0; i < field.data.length; i++, shift += 7) {
                    value |= (long) (field.data[i] & 0x7F) << shift;
                }
                return value;
            }
        }
        return -1;
    }

    /** Hex of a short message. The report strips anything that looks like an id, so hex is safe to log. */
    private static String hexPreview(byte[] bytes) {
        StringBuilder hex = new StringBuilder("[");
        for (int i = 0; i < Math.min(bytes.length, MAX_DESCRIBED_BYTES); i++) {
            if (i > 0) hex.append(' ');
            hex.append(String.format("%02x", bytes[i] & 0xFF));
        }
        return hex.append(']').toString();
    }

    private static List<ProtoEdit.Field> orEmpty(List<ProtoEdit.Field> fields) {
        return fields == null ? Collections.<ProtoEdit.Field>emptyList() : fields;
    }

    // endregion

    private static void ensureComponentMethods(Class<?> type) {
        if (componentClass == type) return;
        mHasViewTracking = findMethod(type, "hasViewTracking");
        mGetViewTracking = findMethod(type, "getViewTracking");
        mGetObservabilityViewName = findMethod(type, "getObservabilityViewName");
        mHasCompactData = findMethod(type, "hasCompactData");
        mGetCompactData = findMethod(type, "getCompactData");
        mGetSerializedSize = findMethod(type, "getSerializedSize");
        mToByteArray = findMethod(type, "toByteArray");
        mParseFrom = findMethod(type, "parseFrom", byte[].class);
        componentClass = type;
    }

    private static void ensureTrackingMethods(Class<?> type) {
        if (trackingClass == type) return;
        mGetViewName = findMethod(type, "getViewName");
        mGetEntityUrn = findMethod(type, "getEntityUrn");
        mGetMetadataList = findMethod(type, "getMetadataList");
        trackingClass = type;
    }

    private static void ensureMetadataMethods(Class<?> type) {
        if (metadataClass == type) return;
        mHasSponsoredData = findMethod(type, "hasSponsoredData");
        metadataClass = type;
    }

    private static void ensureCompactAnyMethods(Class<?> type) {
        if (compactAnyClass == type) return;
        mGetPayload = findMethod(type, "getPayload");
        compactAnyClass = type;
    }

    private static void ensureByteStringAccess(Class<?> type) {
        if (byteStringResolved) return;
        Class<?> base = type;
        while (base != null && !base.getName().equals("com.google.protobuf.ByteString")) {
            base = base.getSuperclass();
        }
        Class<?> methodOwner = base != null ? base : type;
        mByteStringSize = findMethod(methodOwner, "size");
        mByteStringToByteArray = findMethod(methodOwner, "toByteArray");
        try {
            ClassLoader loader = type.getClassLoader();
            Class<?> lit = Class.forName("com.google.protobuf.ByteString$LiteralByteString", false, loader);
            Field bytesField = lit.getDeclaredField("bytes");
            bytesField.setAccessible(true);
            fLiteralBytes = bytesField;
            literalByteStringClass = lit;
            try {
                Class<?> bounded = Class.forName("com.google.protobuf.ByteString$BoundedByteString", false, loader);
                Field off = bounded.getDeclaredField("bytesOffset");
                Field len = bounded.getDeclaredField("bytesLength");
                off.setAccessible(true);
                len.setAccessible(true);
                fBoundedOffset = off;
                fBoundedLength = len;
                boundedByteStringClass = bounded;
            } catch (Throwable ignored) {
            }
        } catch (Throwable ignored) {
        }
        byteStringResolved = true;
    }

    private static Method findMethod(Class<?> type, String name, Class<?>... parameterTypes) {
        try {
            return type.getMethod(name, parameterTypes);
        } catch (NoSuchMethodException ignored) {
            return null;
        }
    }

    private static Object invoke(Method method, Object target) {
        if (method == null || target == null) return null;
        try {
            return method.invoke(target);
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** A component under inspection: its names, plus the payload read zero-copy only when a rule needs it. */
    private static final class Facts {
        final Object component;
        final Object tracking;
        final String name;
        private String screen;
        private byte[] fullBytes;
        private boolean fullDecoded;
        private Object compactPayload;
        private boolean compactPayloadResolved;
        private byte[] compactBytes;
        private int compactFrom;
        private int compactTo;
        private boolean compactSliceResolved;
        private byte[] payloadBytes;
        private int payloadFrom;
        private int payloadTo;
        private boolean payloadResolved;
        private ProtoScanner scan;

        Facts(Object component) {
            this.component = component;
            ensureComponentMethods(component.getClass());
            if (Boolean.TRUE.equals(invoke(mHasViewTracking, component))) {
                this.tracking = invoke(mGetViewTracking, component);
            } else {
                this.tracking = null;
            }
            if (this.tracking != null) {
                ensureTrackingMethods(this.tracking.getClass());
                Object viewName = invoke(mGetViewName, this.tracking);
                this.name = viewName instanceof String ? (String) viewName : "";
            } else {
                this.name = "";
            }
        }

        String screen() {
            if (screen == null) {
                Object value = invoke(mGetObservabilityViewName, component);
                screen = value instanceof String ? (String) value : "";
            }
            return screen;
        }

        boolean onMorePage() {
            return screen().contains("flagshipnav.more");
        }

        String entityUrn() {
            if (tracking == null) return null;
            Object urn = invoke(mGetEntityUrn, tracking);
            return urn instanceof String ? (String) urn : null;
        }

        boolean entityUrnContains(String needle) {
            String urn = entityUrn();
            return urn != null && urn.contains(needle);
        }

        /** CompactAny payload ByteString, or null when absent/empty. */
        private Object compactPayload() {
            if (!compactPayloadResolved) {
                compactPayloadResolved = true;
                if (Boolean.TRUE.equals(invoke(mHasCompactData, component))) {
                    Object compact = invoke(mGetCompactData, component);
                    if (compact != null) {
                        ensureCompactAnyMethods(compact.getClass());
                        compactPayload = invoke(mGetPayload, compact);
                    }
                }
            }
            return compactPayload;
        }

        /** Byte length of the component payload without serializing the component tree. */
        int payloadSize() {
            Object payload = compactPayload();
            if (payload != null) {
                ensureByteStringAccess(payload.getClass());
                Object size = invoke(mByteStringSize, payload);
                if (size instanceof Integer) {
                    int n = ((Integer) size).intValue();
                    if (n > 0) return n;
                }
            }
            Object serialized = invoke(mGetSerializedSize, component);
            if (serialized instanceof Integer) return ((Integer) serialized).intValue();
            byte[] b = bytes();
            return b == null ? -1 : b.length;
        }

        /**
         * Resolves the backing byte slice of {@code compactData.payload_} without copying when it is a
         * protobuf-lite LiteralByteString or BoundedByteString. Never serializes the enclosing Component.
         */
        private void resolveCompactSlice() {
            if (compactSliceResolved) return;
            compactSliceResolved = true;
            Object payload = compactPayload();
            if (payload == null) return;
            ensureByteStringAccess(payload.getClass());
            Class<?> cls = payload.getClass();
            try {
                if (cls == literalByteStringClass && fLiteralBytes != null) {
                    byte[] raw = (byte[]) fLiteralBytes.get(payload);
                    if (raw != null && raw.length > 0) {
                        compactBytes = raw;
                        compactFrom = 0;
                        compactTo = raw.length;
                        return;
                    }
                } else if (cls == boundedByteStringClass && fLiteralBytes != null
                        && fBoundedOffset != null && fBoundedLength != null) {
                    byte[] raw = (byte[]) fLiteralBytes.get(payload);
                    int off = fBoundedOffset.getInt(payload);
                    int len = fBoundedLength.getInt(payload);
                    if (raw != null && len > 0 && off >= 0 && off + len <= raw.length) {
                        compactBytes = raw;
                        compactFrom = off;
                        compactTo = off + len;
                        return;
                    }
                }
            } catch (Throwable ignored) {
            }
            Object copied = invoke(mByteStringToByteArray, payload);
            if (copied instanceof byte[] && ((byte[]) copied).length > 0) {
                compactBytes = (byte[]) copied;
                compactFrom = 0;
                compactTo = compactBytes.length;
            }
        }

        /** Allocation-free ASCII search over {@code compactData.payload_} only (never calls {@code toByteArray()}). */
        boolean compactContainsAscii(String needle) {
            resolveCompactSlice();
            return compactBytes != null && ProtoScanner.containsAscii(compactBytes, compactFrom, compactTo, needle);
        }

        /**
         * Resolves the backing byte slice of {@code compactData.payload_} without copying when possible,
         * falling back to full component serialization when no compact payload is present.
         */
        private void resolvePayloadSlice() {
            if (payloadResolved) return;
            payloadResolved = true;
            resolveCompactSlice();
            if (compactBytes != null) {
                payloadBytes = compactBytes;
                payloadFrom = compactFrom;
                payloadTo = compactTo;
                return;
            }
            byte[] full = bytes();
            if (full != null) {
                payloadBytes = full;
                payloadFrom = 0;
                payloadTo = full.length;
            }
        }

        void rememberPost() {
            resolvePayloadSlice();
            if (payloadBytes == null) return;
            PostMenu.remember(scan(), payloadBytes, payloadFrom, payloadTo, entityUrn());
        }

        boolean payloadContainsAscii(String needle) {
            resolvePayloadSlice();
            return payloadBytes != null && ProtoScanner.containsAscii(payloadBytes, payloadFrom, payloadTo, needle);
        }

        boolean hasExactString(String... values) {
            resolvePayloadSlice();
            if (payloadBytes == null) return false;
            if (!ProtoScanner.containsAny(payloadBytes, payloadFrom, payloadTo, values)) return false;
            return ProtoScanner.containsExactString(scan().strings, values);
        }

        byte[] bytes() {
            if (!fullDecoded) {
                fullBytes = payloadOf(component);
                fullDecoded = true;
            }
            return fullBytes;
        }

        /** Everything the payload holds, strings and images alike. Cached once per component. */
        ProtoScanner scan() {
            if (scan == null) {
                resolvePayloadSlice();
                scan = payloadBytes == null
                        ? ProtoScanner.scan(null)
                        : ProtoScanner.scan(payloadBytes, payloadFrom, payloadTo);
            }
            return scan;
        }
    }
}
