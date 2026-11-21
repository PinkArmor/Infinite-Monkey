package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthenticationVariant(
    @SerializedName("variant_id") String variantId,
    String label,
    List<AuthenticationActiveMutation> mutations,
    @SerializedName("body_preview") String bodyPreview,
    @SerializedName("content_type") String contentType,
    @SerializedName("expected_signal") String expectedSignal) {}
