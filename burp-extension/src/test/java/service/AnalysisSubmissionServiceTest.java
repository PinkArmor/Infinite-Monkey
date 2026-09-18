package service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import http.AiHttpClient;
import http.HttpTransactionExtractor;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.swing.SwingUtilities;
import model.AnalysisResponse;
import model.HttpRequestData;
import model.HttpResponseData;
import model.HttpTransaction;
import org.junit.jupiter.api.Test;
import ui.InfiniteMonkeyTab;

class AnalysisSubmissionServiceTest {
  @Test
  void clickReturnsWhileBackendWaitsAndFailureDoesNotStopNextSelection() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var request = mock(HttpRequest.class);
    var response = mock(HttpResponse.class);
    var pair = mock(HttpRequestResponse.class);
    when(pair.request()).thenReturn(request);
    when(pair.response()).thenReturn(response);
    var transaction =
        new HttpTransaction(
            new HttpRequestData("GET", "https://arbitrary.test/api", Map.of(), null, Map.of()),
            new HttpResponseData(200, Map.of(), "ok"));
    CountDownLatch entered = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    when(extractor.extract(request, response))
        .thenAnswer(
            call -> {
              assertFalse(SwingUtilities.isEventDispatchThread());
              return Optional.of(transaction);
            });
    when(client.analyze(eq(transaction), anyString()))
        .thenAnswer(
            call -> {
              assertFalse(SwingUtilities.isEventDispatchThread());
              entered.countDown();
              assertTrue(release.await(5, TimeUnit.SECONDS));
              throw new IOException("unavailable");
            })
        .thenReturn(new AnalysisResponse("success", List.of()));
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      SwingUtilities.invokeAndWait(() -> service.submit(List.of(pair, pair)));
      assertTrue(entered.await(5, TimeUnit.SECONDS));
      release.countDown();
      verify(tab, timeout(5000))
          .updateJob(argThat(job -> job.status() == model.AnalysisStatus.COMPLETED));
      verify(logging, timeout(5000)).logToError(contains("Backend request failed"));
      verify(client, times(2)).analyze(eq(transaction), anyString());
    } finally {
      release.countDown();
    }
    verify(client).close();
  }

  @Test
  void missingResponseSkipsBackendAndClosedServiceRejectsNewWork() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = mock(HttpRequestResponse.class);
    when(extractor.extract(null, null)).thenReturn(Optional.empty());
    var service = new AnalysisSubmissionService(extractor, client, tab, logging);
    try {
      service.submit(List.of(pair));
      verify(logging, timeout(5000)).logToError(contains("Skipped selection"));
      verify(client, never()).analyze(any());
    } finally {
      service.close();
    }
    service.submit(List.of(pair));
    verify(logging).logToOutput(contains("0 queued, 1 rejected"));
    verify(extractor, times(1)).extract(null, null);
  }
}
