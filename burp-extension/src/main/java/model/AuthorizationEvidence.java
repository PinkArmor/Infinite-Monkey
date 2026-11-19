package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthorizationEvidence(
    String description,
    @SerializedName("original_request") AuthorizationHttpEvidence originalRequest,
    @SerializedName("original_response") AuthorizationHttpEvidence originalResponse,
    AuthorizationHttpEvidence request,
    AuthorizationHttpEvidence response,
    List<AuthorizationChange> changes,
    String owner,
    String marker) {}
