package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/** Requests a specialised probe run sent and what each tested input did. */
public record ProbeSummary(
    String family,
    @SerializedName("request_budget") int requestBudget,
    @SerializedName("requests_used") int requestsUsed,
    List<ProbedInput> inputs,
    List<ProbeExchange> exchanges,
    List<String> limitations) {
  public record ProbedInput(
      @SerializedName("input_id") String inputId, boolean tested, String reaction) {}
}
