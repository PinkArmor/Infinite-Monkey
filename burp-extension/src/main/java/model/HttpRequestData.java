package model;

import java.util.Map;

public record HttpRequestData(
    String method,
    String url,
    Map<String, String> headers,
    String body,
    Map<String, String> parameters) {}
