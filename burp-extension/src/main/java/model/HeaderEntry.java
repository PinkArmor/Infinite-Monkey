package model;

/** Ordered wire representation; unlike a map this preserves repeated headers. */
public record HeaderEntry(String name, String value) {}
