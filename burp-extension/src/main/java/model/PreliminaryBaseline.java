package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/** How the endpoint answers the unchanged request, taken fresh before any variant is sent. */
public record PreliminaryBaseline(
    @SerializedName("status_code") Integer statusCode,
    Integer length,
    @SerializedName("content_type") String contentType,
    @SerializedName("response_time_ms") Integer responseTimeMs,
    @SerializedName("redirect_location") String redirectLocation,
    @SerializedName("set_cookie_names") List<String> setCookieNames,
    boolean stable,
    String note) {}
