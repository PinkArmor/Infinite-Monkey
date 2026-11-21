package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthenticationActiveMutation(
    @SerializedName("variant_id") String variantId,
    String operation,
    List<String> fields,
    @SerializedName("value_preview") String valuePreview,
    String description,
    @SerializedName("logic_ids") List<String> logicIds) {
  public AuthenticationActiveMutation(
      String operation, List<String> fields, String valuePreview, String description) {
    this("", operation, fields, valuePreview, description, List.of());
  }
}
