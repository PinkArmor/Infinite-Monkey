package model;

import java.util.List;

public record Finding(
    String weakness,
    String cwe,
    String severity,
    double confidence,
    List<Evidence> evidence,
    String explanation,
    String recommendation) {}
