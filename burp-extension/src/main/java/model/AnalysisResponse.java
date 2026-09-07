package model;

import java.util.List;

public record AnalysisResponse(String status, List<Finding> findings) {}
