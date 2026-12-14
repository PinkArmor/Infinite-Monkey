package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/** Where one vulnerability family stands after the preliminary test, and why. */
public record TestRecommendation(
    String family,
    String domain,
    String priority,
    String reason,
    @SerializedName("supporting_observations") List<String> supportingObservations,
    @SerializedName("required_context") List<String> requiredContext,
    @SerializedName("analyzer_available") boolean analyzerAvailable,
    @SerializedName("verification_requirement") String verificationRequirement) {}
