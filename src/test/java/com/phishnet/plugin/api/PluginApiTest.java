package com.phishnet.plugin.api;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PluginApiTest {

    // --- PluginResult -------------------------------------------------------------------

    @Test
    void noneFlagsNothing() {
        PluginResult none = PluginResult.none();
        assertFalse(none.flagged());
        assertEquals(0, none.score());
    }

    @Test
    void aFlagKeepsItsScoreLabelAndDetail() {
        PluginResult result = PluginResult.flag(35, "  Odd link  ", " seen twice ");
        assertTrue(result.flagged());
        assertEquals(35, result.score());
        assertEquals("Odd link", result.label());
        assertEquals("seen twice", result.detail());
        assertEquals("", PluginResult.flag(1, "label").detail());
    }

    @Test
    void scoresAreCappedToPlusOrMinusOneHundred() {
        assertEquals(PluginResult.MAX_SCORE, PluginResult.flag(500, "huge").score());
        assertEquals(-PluginResult.MAX_SCORE, PluginResult.flag(-500, "trusted").score());
        assertEquals(-20, PluginResult.flag(-20, "trusted").score());
    }

    @Test
    void aFlagNeedsALabel() {
        assertThrows(IllegalArgumentException.class, () -> PluginResult.flag(10, " "));
        assertThrows(NullPointerException.class, () -> PluginResult.flag(10, null));
    }

    // --- PluginMetadata ------------------------------------------------------------------

    @Test
    void metadataNamesMustBeOneWord() {
        assertEquals("CustomRule", new PluginMetadata("CustomRule", "1.0", "x").name());
        assertThrows(IllegalArgumentException.class, () -> new PluginMetadata("Custom Rule", "1.0", ""));
        assertThrows(IllegalArgumentException.class, () -> new PluginMetadata("", "1.0", ""));
        assertThrows(NullPointerException.class, () -> new PluginMetadata(null, "1.0", ""));
    }

    @Test
    void metadataVersionAndDescriptionAreOptional() {
        PluginMetadata metadata = new PluginMetadata("Rule", null, " Flags things ");
        assertEquals("", metadata.version());
        assertEquals("Flags things", metadata.description());
    }

    // --- ScanContext -------------------------------------------------------------------------

    @Test
    void aContextIsAReadOnlyCopy() {
        List<String> links = new ArrayList<>(List.of("http://a.example/"));
        List<ScanContext.Signal> signals = new ArrayList<>(List.of(
                new ScanContext.Signal("urgencyLanguage", "EMAIL", "Urgent wording", null)));
        ScanContext context = ScanContext.builder(ScanContext.TargetType.EMAIL, "mail.eml")
                .email("a@b.example", null, "", "Hello", links)
                .signals(signals)
                .build();

        links.add("http://b.example/");
        signals.clear();

        assertEquals(List.of("http://a.example/"), context.links());
        assertEquals(1, context.signals().size());
        assertEquals("", context.signals().get(0).evidence());
        assertTrue(context.hasSignal("urgencyLanguage"));
        assertFalse(context.hasSignal("typosquatting"));
        assertThrows(UnsupportedOperationException.class, () -> context.links().add("x"));
        assertThrows(UnsupportedOperationException.class, () -> context.signals().clear());
    }

    @Test
    void fieldsThatDoNotApplyAreEmptyNotNull() {
        ScanContext url = ScanContext.builder(ScanContext.TargetType.URL, "https://example.com")
                .url("https://example.com", "example.com", null, "com", null, null)
                .build();
        assertEquals("", url.registrableDomain());
        assertEquals("", url.path());
        assertEquals("", url.sender());
        assertEquals("", url.subject());
        assertEquals(List.of(), url.links());
        assertEquals(List.of(), url.signals());
        assertEquals(OptionalLong.empty(), url.domainAgeDays());
    }
}
