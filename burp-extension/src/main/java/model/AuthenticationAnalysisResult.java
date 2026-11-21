package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthenticationAnalysisResult(
    String category,
    String observed,
    @SerializedName("endpoint_function") String endpointFunction,
    List<AuthenticationHypothesis> hypotheses,
    @SerializedName("retrieved_sources") List<AuthenticationSource> sources,
    @SerializedName("needs_verification") boolean needsVerification) {}
