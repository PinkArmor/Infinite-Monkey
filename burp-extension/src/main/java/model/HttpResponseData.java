package model;

import com.google.gson.annotations.SerializedName;
import java.util.Map;

public record HttpResponseData(
    @SerializedName("status_code") int statusCode, Map<String, String> headers, String body) {}
