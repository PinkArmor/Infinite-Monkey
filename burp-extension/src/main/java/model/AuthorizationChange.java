package model;

public record AuthorizationChange(
    String location, String before, String after, String description) {}
