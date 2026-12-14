package model;

import com.google.gson.annotations.SerializedName;

/** One place in the request where a test value can go, as mapped by the backend. */
public record PreliminaryInput(
    @SerializedName("input_id") String inputId,
    String location,
    String name,
    @SerializedName("value_preview") String valuePreview,
    @SerializedName("data_type") String dataType,
    int occurrence,
    boolean testable,
    boolean suggested,
    String note) {}
