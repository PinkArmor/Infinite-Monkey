package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthorizationMutation(
    @SerializedName("variant_id") String variantId,
    String operation,
    String location,
    @SerializedName("value_preview") String valuePreview,
    String description,
    @SerializedName("logic_ids") List<String> logicIds) {}
