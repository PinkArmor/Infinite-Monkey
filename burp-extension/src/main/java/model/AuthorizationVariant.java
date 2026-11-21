package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;
import java.util.Map;

public record AuthorizationVariant(
    @SerializedName("variant_id") String variantId,
    String label,
    String method,
    String url,
    Map<String, String> headers,
    String body,
    List<AuthorizationMutation> mutations) {}
