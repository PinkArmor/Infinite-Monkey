package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthorizationHttpEvidence(
    String method,
    String url,
    String body,
    @SerializedName("status_code") Integer statusCode,
    @SerializedName("relevant_headers") List<String> relevantHeaders) {}
