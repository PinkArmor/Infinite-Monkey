package ui;

import model.AnalysisJob;

/** DOM script sink text stored on analysis evidence. */
final class DomScriptText {
  private DomScriptText() {}

  static String from(AnalysisJob job) {
    if (job == null || job.result() == null || job.result().findings() == null) return "";
    StringBuilder out = new StringBuilder();
    for (var finding : job.result().findings()) {
      if (finding.evidence() == null) continue;
      for (var evidence : finding.evidence()) {
        String location = evidence.location() == null ? "" : evidence.location();
        if (!location.startsWith("script:")) continue;
        if (!out.isEmpty()) out.append("\n");
        out.append(location.substring("script:".length())).append("\n");
        out.append(evidence.description() == null ? "" : evidence.description().strip());
        out.append("\n");
      }
    }
    return out.toString().strip();
  }
}
