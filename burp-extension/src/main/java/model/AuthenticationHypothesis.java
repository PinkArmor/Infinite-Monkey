package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthenticationHypothesis(
    String type,
    String reason,
    List<String> evidence,
    @SerializedName("missing_information") List<String> missingInformation,
    @SerializedName("recommended_checks") List<String> recommendedChecks) {}
