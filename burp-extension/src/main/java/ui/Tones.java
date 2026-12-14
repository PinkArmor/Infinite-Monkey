package ui;

import java.awt.Color;

/** Semantic colors. Every use pairs the color with a text label. */
final class Tones {
  private Tones() {}

  static Color severity(UiPalette palette, JobSummary.Severity severity) {
    if (severity == null) return palette.muted();
    return switch (severity) {
      case CRITICAL, HIGH -> palette.danger();
      case MEDIUM -> palette.warning();
      case LOW -> palette.accent();
      case INFO -> palette.muted();
    };
  }

  static Color verification(UiPalette palette, JobSummary.Verification verification) {
    if (verification == null) return palette.muted();
    return switch (verification) {
      case CONFIRMED -> palette.success();
      case POTENTIAL, NEEDS_VERIFICATION -> palette.warning();
      case FAILED -> palette.danger();
      default -> palette.muted();
    };
  }

  static Color status(UiPalette palette, JobSummary.StatusKind kind) {
    return switch (kind) {
      case BUSY -> palette.accent();
      case NEEDS_ACTION -> palette.warning();
      case DONE -> palette.success();
      case FAILED -> palette.danger();
      case CANCELLED -> palette.muted();
    };
  }
}
