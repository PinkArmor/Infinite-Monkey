package http;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.google.gson.Gson;
import com.google.gson.JsonParser;
import java.util.List;
import org.junit.jupiter.api.Test;

class HttpTransactionExtractorTest {
  @Test
  void extractsCapturedPair() {
    HttpRequest request = mock(HttpRequest.class);
    HttpResponse response = mock(HttpResponse.class);
    ByteArray body = mock(ByteArray.class);
    when(body.length()).thenReturn(4);
    when(request.body()).thenReturn(body);
    when(response.body()).thenReturn(body);
    when(request.method()).thenReturn("GET");
    when(request.url()).thenReturn("http://lab.local/test?id=1");
    when(request.bodyToString()).thenReturn("");
    when(response.bodyToString()).thenReturn("test");
    when(response.statusCode()).thenReturn((short) 200);
    HttpHeader header = mock(HttpHeader.class);
    when(header.name()).thenReturn("Content-Type");
    when(header.value()).thenReturn("text/html");
    HttpHeader cookie1 = mock(HttpHeader.class);
    HttpHeader cookie2 = mock(HttpHeader.class);
    when(cookie1.name()).thenReturn("Cookie");
    when(cookie1.value()).thenReturn("q=first");
    when(cookie2.name()).thenReturn("Cookie");
    when(cookie2.value()).thenReturn("q=second");
    when(request.headers()).thenReturn(List.of(cookie1, cookie2));
    when(response.headers()).thenReturn(List.of(header));
    ParsedHttpParameter parameter = mock(ParsedHttpParameter.class);
    when(parameter.name()).thenReturn("id");
    when(parameter.value()).thenReturn("1");
    when(request.parameters()).thenReturn(List.of(parameter));
    var transaction = new HttpTransactionExtractor(1000).extract(request, response).orElseThrow();
    assertEquals("GET", transaction.request().method());
    assertEquals("1", transaction.request().parameters().get("id"));
    assertEquals("text/html", transaction.response().headers().get("Content-Type"));
    assertEquals(200, transaction.response().statusCode());
    assertEquals("test", transaction.response().body());
    assertEquals(2, transaction.request().headerEntries().size());
    assertEquals("q=first", transaction.request().headerEntries().get(0).value());
    assertEquals("q=second", transaction.request().headerEntries().get(1).value());
    var wire = JsonParser.parseString(new Gson().toJson(transaction)).getAsJsonObject();
    assertEquals(2, wire.getAsJsonObject("request").getAsJsonArray("header_entries").size());
    assertEquals("text/html", transaction.response().headerEntries().get(0).value());
    assertTrue(new HttpTransactionExtractor(1).extract(request, response).isEmpty());
  }

  @Test
  void skipsMissingPair() {
    var extractor = new HttpTransactionExtractor(1000);
    assertTrue(extractor.extract(null, null).isEmpty());
    assertTrue(extractor.extract(mock(HttpRequest.class), null).isEmpty());
  }
}
