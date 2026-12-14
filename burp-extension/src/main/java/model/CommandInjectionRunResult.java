package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record CommandInjectionRunResult(
    String verdict,
    double confidence,
    String explanation,
    @SerializedName("evidence_summary") String evidenceSummary,
    List<String> limitations) {}
