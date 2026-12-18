package com.e2ee.client.ui;

import java.awt.Color;
import java.util.Locale;

/**
 * Immutable visual palette definitions for the 4 live-switchable desktop messenger themes.
 */
public enum ThemePalette {

    AURORA_GLASS_INDIGO(
            "Aurora Glass Indigo",
            "Aurora Indigo",
            false,
            AmbientStyle.AURORA_INDIGO,
            // Core surfaces
            hex(0x0B0E14), // canvasBg
            hex(0x131722), // sidebarBg / header
            hex(0x1A2030), // surfaceBg / cards / inputs
            hex(0x222A3E), // hoverBg
            hex(0x26314D), // selectedBg
            hex(0x151B29), // inputBg
            hex(0x2B3448), // border
            rgba(0x58, 0x65, 0xF2, 0x66), // glowBorder
            hex(0xE6EDF3), // textPrimary
            hex(0x8B949E), // textMuted
            // Primary & highlights
            hex(0x5865F2), // primaryStart
            hex(0x7C5CFC), // primaryEnd
            hex(0x6975F8), // primaryHover
            hex(0x4752C4), // primaryPressed
            hex(0x38BDF8), // accentHighlight (cyan)
            hex(0x5865F2), // tabUnderlineStart
            hex(0x38BDF8), // tabUnderlineEnd
            // Semantic / status
            hex(0x23A55A), // onlineColor
            hex(0x123524), // verifiedBg
            hex(0x34D399), // verifiedFg
            hex(0x23A55A), // verifiedBorder
            hex(0x3D2D12), // warningBg
            hex(0xF0B232), // warningFg
            hex(0xF0B232), // warningBorder
            hex(0xF0B232), // countdownStart
            hex(0x38BDF8), // countdownEnd
            hex(0xDA373C), // dangerColor
            hex(0x3D171D), // dangerBg
            hex(0xFF9EA3), // dangerFg
            hex(0xDA373C), // dangerBorder
            // Buttons
            Color.WHITE, // btnPrimaryFg
            hex(0x22293B), // btnPrimaryDisabledBg
            hex(0x2E374D), // btnPrimaryDisabledBorder
            hex(0x1E2538), // btnSecondaryBg
            hex(0xE6EDF3), // btnSecondaryFg
            hex(0x333F59), // btnSecondaryBorder
            hex(0x262F47), // btnSecondaryHover
            hex(0x2E3854), // btnSecondaryPressed
            hex(0x171C29), // btnSecondaryDisabledBg
            hex(0x252D3F), // btnSecondaryDisabledBorder
            hex(0x521C22), // btnDangerBg
            hex(0xFFD6DA), // btnDangerFg
            hex(0xDA373C), // btnDangerBorder
            hex(0x662229), // btnDangerHover
            hex(0x7A2730), // btnDangerPressed
            hex(0x2B161B), // btnDangerDisabledBg
            hex(0x4E232A), // btnDangerDisabledBorder
            hex(0x747F91), // btnDisabledFg
            // Chat bubbles
            hex(0x1F2744), // ownBubbleBg
            hex(0x424E8C), // ownBubbleBorder
            hex(0x171D2C), // peerBubbleBg
            hex(0x2B3448), // peerBubbleBorder
            hex(0x34D399), // ownSenderColor
            hex(0x38BDF8), // peerSenderColor
            // Code & syntax
            hex(0x0F141F), // codeBg
            hex(0x171E2E), // codeHeaderBg
            hex(0x2B3448), // codeBorder
            hex(0xE6EDF3), // codeText
            hex(0x6E7889), // codeLineNum
            hex(0x7DD3FC), // tokKeyword
            hex(0x86EFAC), // tokString
            hex(0x8B949E), // tokComment
            hex(0xFCD34D), // tokNumber
            // Ambient & shadow
            rgba(0x00, 0x00, 0x00, 0x55), // cardShadowColor
            hex(0x38BDF8), // focusRingStart
            hex(0x7C5CFC), // focusRingEnd
            hex(0x5865F2), // ambientOrb1
            hex(0x7C5CFC), // ambientOrb2
            hex(0x38BDF8), // ambientOrb3
            new Color[][] {
                { hex(0x5865F2), hex(0x38BDF8) },
                { hex(0x7C5CFC), hex(0xEC4899) },
                { hex(0x0EA5E9), hex(0x23A55A) },
                { hex(0x6366F1), hex(0x8B5CF6) },
                { hex(0x14B8A6), hex(0x38BDF8) },
                { hex(0xF59E0B), hex(0xEF4444) }
            }),

    SUNSET_CORAL_GOLD(
            "Sunset Coral & Gold",
            "Sunset Coral",
            false,
            AmbientStyle.SUNSET_CORAL,
            // Core surfaces
            hex(0x140F17), // canvasBg
            hex(0x1B141F), // sidebarBg / header
            hex(0x241B29), // surfaceBg / cards / inputs
            hex(0x2E2334), // hoverBg
            hex(0x3B283D), // selectedBg
            hex(0x1D1522), // inputBg
            hex(0x3B2D42), // border
            rgba(0xFF, 0x92, 0x48, 0x6E), // glowBorder
            hex(0xF5ECF2), // textPrimary
            hex(0xA995A5), // textMuted
            // Primary & highlights
            hex(0xFF5E7E), // primaryStart
            hex(0xFF9248), // primaryEnd
            hex(0xFF708D), // primaryHover
            hex(0xE04868), // primaryPressed
            hex(0xFFD166), // accentHighlight (gold)
            hex(0xFF5E7E), // tabUnderlineStart
            hex(0xFFD166), // tabUnderlineEnd
            // Semantic / status
            hex(0x34D399), // onlineColor
            hex(0x13362B), // verifiedBg
            hex(0x34D399), // verifiedFg
            hex(0x34D399), // verifiedBorder
            hex(0x3D2618), // warningBg
            hex(0xFFD166), // warningFg
            hex(0xFF9248), // warningBorder
            hex(0xFF9248), // countdownStart
            hex(0xFFD166), // countdownEnd
            hex(0xFF4D6D), // dangerColor
            hex(0x471825), // dangerBg
            hex(0xFFA6B6), // dangerFg
            hex(0xFF4D6D), // dangerBorder
            // Buttons
            Color.WHITE, // btnPrimaryFg
            hex(0x34212C), // btnPrimaryDisabledBg
            hex(0x472D3C), // btnPrimaryDisabledBorder
            hex(0x2B2032), // btnSecondaryBg
            hex(0xF5ECF2), // btnSecondaryFg
            hex(0x4B3854), // btnSecondaryBorder
            hex(0x36283E), // btnSecondaryHover
            hex(0x41304B), // btnSecondaryPressed
            hex(0x201825), // btnSecondaryDisabledBg
            hex(0x34273B), // btnSecondaryDisabledBorder
            hex(0x5E1C2D), // btnDangerBg
            hex(0xFFD6DF), // btnDangerFg
            hex(0xFF4D6D), // btnDangerBorder
            hex(0x732338), // btnDangerHover
            hex(0x882942), // btnDangerPressed
            hex(0x301720), // btnDangerDisabledBg
            hex(0x552432), // btnDangerDisabledBorder
            hex(0x8A7686), // btnDisabledFg
            // Chat bubbles (warm coral-plum outgoing)
            hex(0x381E2F), // ownBubbleBg
            hex(0x8C3D5C), // ownBubbleBorder
            hex(0x221928), // peerBubbleBg
            hex(0x3B2D42), // peerBubbleBorder
            hex(0xFFD166), // ownSenderColor
            hex(0xFF8FA3), // peerSenderColor
            // Code & syntax
            hex(0x16101B), // codeBg
            hex(0x221828), // codeHeaderBg
            hex(0x3B2D42), // codeBorder
            hex(0xF5ECF2), // codeText
            hex(0x8B7787), // codeLineNum
            hex(0xFF8FA3), // tokKeyword
            hex(0x6EE7B7), // tokString
            hex(0xA995A5), // tokComment
            hex(0xFFD166), // tokNumber
            // Ambient & shadow
            rgba(0x00, 0x00, 0x00, 0x60), // cardShadowColor
            hex(0xFF5E7E), // focusRingStart
            hex(0xFFD166), // focusRingEnd
            hex(0xFF5E7E), // ambientOrb1
            hex(0xFF9248), // ambientOrb2
            hex(0xFFD166), // ambientOrb3
            new Color[][] {
                { hex(0xFF5E7E), hex(0xFF9248) },
                { hex(0xFF9248), hex(0xFFD166) },
                { hex(0xEC4899), hex(0xA855F7) },
                { hex(0xF43F5E), hex(0xFB7185) },
                { hex(0x34D399), hex(0x10B981) },
                { hex(0xF59E0B), hex(0xF97316) }
            }),

    WARM_EDITORIAL_PAPER(
            "Warm Editorial Paper",
            "Editorial Paper",
            true,
            AmbientStyle.EDITORIAL_LIGHT,
            // Core surfaces
            hex(0xF6F3EE), // canvasBg
            hex(0xFFFFFF), // sidebarBg / header (elevated white)
            hex(0xFFFFFF), // surfaceBg / cards / inputs
            hex(0xEFEAE2), // hoverBg
            hex(0xF7EBE7), // selectedBg
            hex(0xFAF8F5), // inputBg
            hex(0xE6E0D6), // border (warm sand)
            hex(0xD9CFC1), // glowBorder (crisp warm edge)
            hex(0x1C1917), // textPrimary (deep espresso ink)
            hex(0x78716C), // textMuted
            // Primary & highlights
            hex(0xD95338), // primaryStart (terracotta)
            hex(0xD95338), // primaryEnd
            hex(0xC4452C), // primaryHover
            hex(0xAD3A23), // primaryPressed
            hex(0xD95338), // accentHighlight
            hex(0xD95338), // tabUnderlineStart
            hex(0xD95338), // tabUnderlineEnd
            // Semantic / status
            hex(0x2E7D5B), // onlineColor (sage)
            hex(0xE8F5EE), // verifiedBg
            hex(0x1F5E43), // verifiedFg
            hex(0x88C5A7), // verifiedBorder
            hex(0xFEF3C7), // warningBg
            hex(0x92400E), // warningFg
            hex(0xD97706), // warningBorder
            hex(0xD95338), // countdownStart
            hex(0xD97706), // countdownEnd
            hex(0xDC2626), // dangerColor
            hex(0xFEE2E2), // dangerBg
            hex(0x991B1B), // dangerFg
            hex(0xDC2626), // dangerBorder
            // Buttons
            Color.WHITE, // btnPrimaryFg
            hex(0xE7C5BE), // btnPrimaryDisabledBg
            hex(0xDCACA2), // btnPrimaryDisabledBorder
            hex(0xF4EFE7), // btnSecondaryBg
            hex(0x1C1917), // btnSecondaryFg
            hex(0xD8CFC2), // btnSecondaryBorder
            hex(0xEAE2D6), // btnSecondaryHover
            hex(0xDFD5C5), // btnSecondaryPressed
            hex(0xF5F2EC), // btnSecondaryDisabledBg
            hex(0xE6E0D6), // btnSecondaryDisabledBorder
            hex(0xFEE2E2), // btnDangerBg
            hex(0x991B1B), // btnDangerFg
            hex(0xEF9A9A), // btnDangerBorder
            hex(0xFECACA), // btnDangerHover
            hex(0xFCA5A5), // btnDangerPressed
            hex(0xF8ECEC), // btnDangerDisabledBg
            hex(0xE7D0D0), // btnDangerDisabledBorder
            hex(0x8C857F), // btnDisabledFg (high contrast on light)
            // Chat bubbles
            hex(0xFCECE7), // ownBubbleBg
            hex(0xE8B8AC), // ownBubbleBorder
            hex(0xFFFFFF), // peerBubbleBg
            hex(0xE6E0D6), // peerBubbleBorder
            hex(0xB83B22), // ownSenderColor
            hex(0x2E7D5B), // peerSenderColor
            // Code & syntax (warm cream block with dark crisp syntax ink)
            hex(0xFBF6E9), // codeBg
            hex(0xF3EAD6), // codeHeaderBg
            hex(0xE5DCC5), // codeBorder
            hex(0x1C1917), // codeText
            hex(0x8C8277), // codeLineNum
            hex(0xB93815), // tokKeyword (terracotta ink)
            hex(0x15803D), // tokString (forest green)
            hex(0x78716C), // tokComment (warm stone)
            hex(0xB45309), // tokNumber (amber brown)
            // Ambient & shadow
            rgba(0x4A, 0x35, 0x20, 0x1A), // cardShadowColor (soft warm drop shadow)
            hex(0xD95338), // focusRingStart
            hex(0xD95338), // focusRingEnd
            hex(0xFFFFFF), // ambientOrb1 (unused in light mode)
            hex(0xFFFFFF), // ambientOrb2
            hex(0xFFFFFF), // ambientOrb3
            new Color[][] { // Pastel circular monogram avatars
                { hex(0xF7CFC5), hex(0xF3B7A8) },
                { hex(0xC9E7D7), hex(0xAEE0C6) },
                { hex(0xD6E4F7), hex(0xBAD2F4) },
                { hex(0xF5E1B8), hex(0xEED096) },
                { hex(0xE3D5F5), hex(0xD2BCF0) },
                { hex(0xF7D3E3), hex(0xF0B9D1) }
            }),

    INDIGO_SLATE(
            "Indigo Slate",
            "Indigo Slate",
            false,
            AmbientStyle.MATTE_SLATE,
            // Core surfaces
            hex(0x0E1117), // canvasBg
            hex(0x161B22), // sidebarBg / header
            hex(0x1E242E), // surfaceBg / cards / inputs
            hex(0x262D38), // hoverBg
            hex(0x26314A), // selectedBg
            hex(0x161B22), // inputBg
            hex(0x2F3744), // border
            hex(0x3D4759), // glowBorder (crisp edge)
            hex(0xE6EDF3), // textPrimary
            hex(0x8B949E), // textMuted
            // Primary & highlights
            hex(0x5865F2), // primaryStart
            hex(0x5865F2), // primaryEnd (solid crisp primary)
            hex(0x6875F5), // primaryHover
            hex(0x4752C4), // primaryPressed
            hex(0x5865F2), // accentHighlight
            hex(0x5865F2), // tabUnderlineStart
            hex(0x5865F2), // tabUnderlineEnd
            // Semantic / status
            hex(0x23A55A), // onlineColor
            hex(0x133322), // verifiedBg
            hex(0x34D399), // verifiedFg
            hex(0x23A55A), // verifiedBorder
            hex(0x3A2C14), // warningBg
            hex(0xF0B232), // warningFg
            hex(0xF0B232), // warningBorder
            hex(0xF0B232), // countdownStart
            hex(0xF0B232), // countdownEnd
            hex(0xDA373C), // dangerColor
            hex(0x3B181E), // dangerBg
            hex(0xFF9EA3), // dangerFg
            hex(0xDA373C), // dangerBorder
            // Buttons
            Color.WHITE, // btnPrimaryFg
            hex(0x242A40), // btnPrimaryDisabledBg
            hex(0x323A57), // btnPrimaryDisabledBorder
            hex(0x262D38), // btnSecondaryBg
            hex(0xE6EDF3), // btnSecondaryFg
            hex(0x384152), // btnSecondaryBorder
            hex(0x2F3744), // btnSecondaryHover
            hex(0x394252), // btnSecondaryPressed
            hex(0x1B2028), // btnSecondaryDisabledBg
            hex(0x282F3B), // btnSecondaryDisabledBorder
            hex(0x521B21), // btnDangerBg
            hex(0xFFD6DA), // btnDangerFg
            hex(0xDA373C), // btnDangerBorder
            hex(0x652128), // btnDangerHover
            hex(0x782830), // btnDangerPressed
            hex(0x2B161B), // btnDangerDisabledBg
            hex(0x4E232A), // btnDangerDisabledBorder
            hex(0x7B8494), // btnDisabledFg
            // Chat bubbles (flat subtle indigo outgoing, dark slate incoming)
            hex(0x1F2740), // ownBubbleBg
            hex(0x3B4778), // ownBubbleBorder
            hex(0x1E242E), // peerBubbleBg
            hex(0x2F3744), // peerBubbleBorder
            hex(0x8E9BFF), // ownSenderColor
            hex(0x58D19A), // peerSenderColor
            // Code & syntax
            hex(0x12161D), // codeBg
            hex(0x1B212B), // codeHeaderBg
            hex(0x2F3744), // codeBorder
            hex(0xE6EDF3), // codeText
            hex(0x737D8C), // codeLineNum
            hex(0x79C0FF), // tokKeyword
            hex(0x7EE787), // tokString
            hex(0x8B949E), // tokComment
            hex(0xF2CC60), // tokNumber
            // Ambient & shadow
            rgba(0x00, 0x00, 0x00, 0x45), // cardShadowColor
            hex(0x5865F2), // focusRingStart
            hex(0x5865F2), // focusRingEnd
            hex(0x5865F2), // ambientOrb1
            hex(0x5865F2), // ambientOrb2
            hex(0x5865F2), // ambientOrb3
            new Color[][] {
                { hex(0x5865F2), hex(0x5865F2) },
                { hex(0x23A55A), hex(0x23A55A) },
                { hex(0x38BDF8), hex(0x38BDF8) },
                { hex(0xA855F7), hex(0xA855F7) },
                { hex(0xF0B232), hex(0xF0B232) },
                { hex(0xEC4899), hex(0xEC4899) }
            });

    public enum AmbientStyle {
        AURORA_INDIGO,
        SUNSET_CORAL,
        EDITORIAL_LIGHT,
        MATTE_SLATE
    }

    public final String displayName;
    public final String shortName;
    public final boolean lightMode;
    public final AmbientStyle ambientStyle;

    public final Color canvasBg;
    public final Color sidebarBg;
    public final Color surfaceBg;
    public final Color hoverBg;
    public final Color selectedBg;
    public final Color inputBg;
    public final Color border;
    public final Color glowBorder;
    public final Color textPrimary;
    public final Color textMuted;

    public final Color primaryStart;
    public final Color primaryEnd;
    public final Color primaryHover;
    public final Color primaryPressed;
    public final Color accentHighlight;
    public final Color tabUnderlineStart;
    public final Color tabUnderlineEnd;

    public final Color onlineColor;
    public final Color verifiedBg;
    public final Color verifiedFg;
    public final Color verifiedBorder;
    public final Color warningBg;
    public final Color warningFg;
    public final Color warningBorder;
    public final Color countdownStart;
    public final Color countdownEnd;
    public final Color dangerColor;
    public final Color dangerBg;
    public final Color dangerFg;
    public final Color dangerBorder;

    public final Color btnPrimaryFg;
    public final Color btnPrimaryDisabledBg;
    public final Color btnPrimaryDisabledBorder;
    public final Color btnSecondaryBg;
    public final Color btnSecondaryFg;
    public final Color btnSecondaryBorder;
    public final Color btnSecondaryHover;
    public final Color btnSecondaryPressed;
    public final Color btnSecondaryDisabledBg;
    public final Color btnSecondaryDisabledBorder;
    public final Color btnDangerBg;
    public final Color btnDangerFg;
    public final Color btnDangerBorder;
    public final Color btnDangerHover;
    public final Color btnDangerPressed;
    public final Color btnDangerDisabledBg;
    public final Color btnDangerDisabledBorder;
    public final Color btnDisabledFg;

    public final Color ownBubbleBg;
    public final Color ownBubbleBorder;
    public final Color peerBubbleBg;
    public final Color peerBubbleBorder;
    public final Color ownSenderColor;
    public final Color peerSenderColor;

    public final Color codeBg;
    public final Color codeHeaderBg;
    public final Color codeBorder;
    public final Color codeText;
    public final Color codeLineNum;
    public final Color tokKeyword;
    public final Color tokString;
    public final Color tokComment;
    public final Color tokNumber;

    public final Color cardShadowColor;
    public final Color focusRingStart;
    public final Color focusRingEnd;
    public final Color ambientOrb1;
    public final Color ambientOrb2;
    public final Color ambientOrb3;
    private final Color[][] avatarPalette;

    ThemePalette(
            String displayName,
            String shortName,
            boolean lightMode,
            AmbientStyle ambientStyle,
            Color canvasBg,
            Color sidebarBg,
            Color surfaceBg,
            Color hoverBg,
            Color selectedBg,
            Color inputBg,
            Color border,
            Color glowBorder,
            Color textPrimary,
            Color textMuted,
            Color primaryStart,
            Color primaryEnd,
            Color primaryHover,
            Color primaryPressed,
            Color accentHighlight,
            Color tabUnderlineStart,
            Color tabUnderlineEnd,
            Color onlineColor,
            Color verifiedBg,
            Color verifiedFg,
            Color verifiedBorder,
            Color warningBg,
            Color warningFg,
            Color warningBorder,
            Color countdownStart,
            Color countdownEnd,
            Color dangerColor,
            Color dangerBg,
            Color dangerFg,
            Color dangerBorder,
            Color btnPrimaryFg,
            Color btnPrimaryDisabledBg,
            Color btnPrimaryDisabledBorder,
            Color btnSecondaryBg,
            Color btnSecondaryFg,
            Color btnSecondaryBorder,
            Color btnSecondaryHover,
            Color btnSecondaryPressed,
            Color btnSecondaryDisabledBg,
            Color btnSecondaryDisabledBorder,
            Color btnDangerBg,
            Color btnDangerFg,
            Color btnDangerBorder,
            Color btnDangerHover,
            Color btnDangerPressed,
            Color btnDangerDisabledBg,
            Color btnDangerDisabledBorder,
            Color btnDisabledFg,
            Color ownBubbleBg,
            Color ownBubbleBorder,
            Color peerBubbleBg,
            Color peerBubbleBorder,
            Color ownSenderColor,
            Color peerSenderColor,
            Color codeBg,
            Color codeHeaderBg,
            Color codeBorder,
            Color codeText,
            Color codeLineNum,
            Color tokKeyword,
            Color tokString,
            Color tokComment,
            Color tokNumber,
            Color cardShadowColor,
            Color focusRingStart,
            Color focusRingEnd,
            Color ambientOrb1,
            Color ambientOrb2,
            Color ambientOrb3,
            Color[][] avatarPalette) {
        this.displayName = displayName;
        this.shortName = shortName;
        this.lightMode = lightMode;
        this.ambientStyle = ambientStyle;
        this.canvasBg = canvasBg;
        this.sidebarBg = sidebarBg;
        this.surfaceBg = surfaceBg;
        this.hoverBg = hoverBg;
        this.selectedBg = selectedBg;
        this.inputBg = inputBg;
        this.border = border;
        this.glowBorder = glowBorder;
        this.textPrimary = textPrimary;
        this.textMuted = textMuted;
        this.primaryStart = primaryStart;
        this.primaryEnd = primaryEnd;
        this.primaryHover = primaryHover;
        this.primaryPressed = primaryPressed;
        this.accentHighlight = accentHighlight;
        this.tabUnderlineStart = tabUnderlineStart;
        this.tabUnderlineEnd = tabUnderlineEnd;
        this.onlineColor = onlineColor;
        this.verifiedBg = verifiedBg;
        this.verifiedFg = verifiedFg;
        this.verifiedBorder = verifiedBorder;
        this.warningBg = warningBg;
        this.warningFg = warningFg;
        this.warningBorder = warningBorder;
        this.countdownStart = countdownStart;
        this.countdownEnd = countdownEnd;
        this.dangerColor = dangerColor;
        this.dangerBg = dangerBg;
        this.dangerFg = dangerFg;
        this.dangerBorder = dangerBorder;
        this.btnPrimaryFg = btnPrimaryFg;
        this.btnPrimaryDisabledBg = btnPrimaryDisabledBg;
        this.btnPrimaryDisabledBorder = btnPrimaryDisabledBorder;
        this.btnSecondaryBg = btnSecondaryBg;
        this.btnSecondaryFg = btnSecondaryFg;
        this.btnSecondaryBorder = btnSecondaryBorder;
        this.btnSecondaryHover = btnSecondaryHover;
        this.btnSecondaryPressed = btnSecondaryPressed;
        this.btnSecondaryDisabledBg = btnSecondaryDisabledBg;
        this.btnSecondaryDisabledBorder = btnSecondaryDisabledBorder;
        this.btnDangerBg = btnDangerBg;
        this.btnDangerFg = btnDangerFg;
        this.btnDangerBorder = btnDangerBorder;
        this.btnDangerHover = btnDangerHover;
        this.btnDangerPressed = btnDangerPressed;
        this.btnDangerDisabledBg = btnDangerDisabledBg;
        this.btnDangerDisabledBorder = btnDangerDisabledBorder;
        this.btnDisabledFg = btnDisabledFg;
        this.ownBubbleBg = ownBubbleBg;
        this.ownBubbleBorder = ownBubbleBorder;
        this.peerBubbleBg = peerBubbleBg;
        this.peerBubbleBorder = peerBubbleBorder;
        this.ownSenderColor = ownSenderColor;
        this.peerSenderColor = peerSenderColor;
        this.codeBg = codeBg;
        this.codeHeaderBg = codeHeaderBg;
        this.codeBorder = codeBorder;
        this.codeText = codeText;
        this.codeLineNum = codeLineNum;
        this.tokKeyword = tokKeyword;
        this.tokString = tokString;
        this.tokComment = tokComment;
        this.tokNumber = tokNumber;
        this.cardShadowColor = cardShadowColor;
        this.focusRingStart = focusRingStart;
        this.focusRingEnd = focusRingEnd;
        this.ambientOrb1 = ambientOrb1;
        this.ambientOrb2 = ambientOrb2;
        this.ambientOrb3 = ambientOrb3;
        this.avatarPalette = avatarPalette;
    }

    public boolean hasAmbientOrbs() {
        return ambientStyle == AmbientStyle.AURORA_INDIGO
                || ambientStyle == AmbientStyle.SUNSET_CORAL;
    }

    public boolean hasPrimaryGradient() {
        return !primaryStart.equals(primaryEnd);
    }

    public boolean hasWarmDropShadow() {
        return lightMode;
    }

    public boolean hasGlowingBorders() {
        return ambientStyle == AmbientStyle.AURORA_INDIGO
                || ambientStyle == AmbientStyle.SUNSET_CORAL;
    }

    public Color[] avatarGradientFor(String username) {
        String key = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        int hash = 0;
        for (int i = 0; i < key.length(); i++) {
            hash = 31 * hash + key.charAt(i);
        }
        int idx = Math.floorMod(hash, avatarPalette.length);
        return avatarPalette[idx];
    }

    public Color avatarTextColor() {
        return lightMode ? textPrimary : Color.WHITE;
    }

    public Color selectionForeground() {
        return lightMode ? Color.WHITE : textPrimary;
    }

    public static ThemePalette fromKey(String raw) {
        if (raw == null || raw.isBlank()) {
            return AURORA_GLASS_INDIGO;
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        for (ThemePalette palette : values()) {
            if (palette.name().equals(normalized)
                    || palette.displayName.equalsIgnoreCase(raw.trim())) {
                return palette;
            }
        }
        return AURORA_GLASS_INDIGO;
    }

    @Override
    public String toString() {
        return displayName;
    }

    private static Color hex(int rgb) {
        return new Color((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF);
    }

    private static Color rgba(int r, int g, int b, int a) {
        return new Color(r, g, b, a);
    }
}
