package contextmenu;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.InvocationType;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import javax.swing.JMenuItem;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;

class InfiniteMonkeyContextMenuTest {
  @Test
  void proxyHistoryClickSubmitsExactlyOneSelectedPair() throws Exception {
    ContextMenuEvent event = mock(ContextMenuEvent.class);
    var first = mock(HttpRequestResponse.class);
    when(first.request()).thenReturn(mock(HttpRequest.class));
    var selection = new ArrayList<>(List.of(first));
    when(event.selectedRequestResponses()).thenReturn(selection);
    when(event.toolType()).thenReturn(ToolType.PROXY);
    when(event.invocationType()).thenReturn(InvocationType.PROXY_HISTORY);
    List<List<HttpRequestResponse>> submissions = new ArrayList<>();
    SwingUtilities.invokeAndWait(
        () -> {
          var menu = new InfiniteMonkeyContextMenu(submissions::add).provideMenuItems(event);
          assertTrue(submissions.isEmpty());
          selection.clear();
          JMenuItem item = (JMenuItem) menu.getFirst();
          assertEquals("Send to Infinite Monkey", item.getText());
          item.doClick();
          assertEquals(List.of(List.of(first)), submissions);
        });
  }

  @Test
  void emptySelectionHasNoAction() {
    ContextMenuEvent event = mock(ContextMenuEvent.class);
    when(event.selectedRequestResponses()).thenReturn(List.of());
    when(event.toolType()).thenReturn(ToolType.PROXY);
    when(event.invocationType()).thenReturn(InvocationType.PROXY_HISTORY);
    assertTrue(new InfiniteMonkeyContextMenu(ignored -> fail()).provideMenuItems(event).isEmpty());
  }

  @Test
  void viewerAndEditorUseFullPairRegardlessOfSelection() throws Exception {
    var pair = mock(HttpRequestResponse.class);
    when(pair.request()).thenReturn(mock(HttpRequest.class));
    var editor = mock(MessageEditorHttpRequestResponse.class);
    when(editor.requestResponse()).thenReturn(pair);
    List<List<HttpRequestResponse>> submitted = new ArrayList<>();
    for (var type :
        List.of(
            InvocationType.MESSAGE_VIEWER_REQUEST,
            InvocationType.MESSAGE_VIEWER_RESPONSE,
            InvocationType.MESSAGE_EDITOR_REQUEST,
            InvocationType.MESSAGE_EDITOR_RESPONSE)) {
      var event = mock(ContextMenuEvent.class);
      when(event.toolType()).thenReturn(ToolType.PROXY);
      when(event.invocationType()).thenReturn(type);
      when(event.selectedRequestResponses()).thenReturn(List.of());
      when(event.messageEditorRequestResponse()).thenReturn(Optional.of(editor));
      SwingUtilities.invokeAndWait(
          () -> {
            var menu = new InfiniteMonkeyContextMenu(submitted::add).provideMenuItems(event);
            assertEquals(1, menu.size());
            ((JMenuItem) menu.getFirst()).doClick();
          });
    }
    assertEquals(4, submitted.size());
    assertTrue(submitted.stream().allMatch(items -> items.equals(List.of(pair))));
    verify(editor, never()).selectionOffsets();
  }

  @Test
  void proxyHistoryMultiSelectionOffersSequenceAnalysis() throws Exception {
    var pair = mock(HttpRequestResponse.class);
    when(pair.request()).thenReturn(mock(HttpRequest.class));
    var event = mock(ContextMenuEvent.class);
    when(event.toolType()).thenReturn(ToolType.PROXY);
    when(event.invocationType()).thenReturn(InvocationType.PROXY_HISTORY);
    when(event.selectedRequestResponses()).thenReturn(List.of(pair, pair));
    List<List<HttpRequestResponse>> sequences = new ArrayList<>();
    var menu = new InfiniteMonkeyContextMenu(ignored -> fail(), sequences::add);
    SwingUtilities.invokeAndWait(
        () -> {
          var items = menu.provideMenuItems(event);
          assertEquals(1, items.size());
          JMenuItem item = (JMenuItem) items.getFirst();
          assertEquals("Analyze selected sequence with Infinite Monkey...", item.getText());
          item.doClick();
        });
    assertEquals(List.of(List.of(pair, pair)), sequences);
  }

  @Test
  void unrelatedContextsHaveNoAction() {
    var pair = mock(HttpRequestResponse.class);
    when(pair.request()).thenReturn(mock(HttpRequest.class));
    var event = mock(ContextMenuEvent.class);
    when(event.toolType()).thenReturn(ToolType.REPEATER);
    when(event.invocationType()).thenReturn(InvocationType.PROXY_HISTORY);
    when(event.selectedRequestResponses()).thenReturn(List.of(pair, pair));
    var menu = new InfiniteMonkeyContextMenu(ignored -> fail(), ignored -> fail());
    when(event.toolType()).thenReturn(ToolType.REPEATER);
    assertTrue(menu.provideMenuItems(event).isEmpty());
    when(event.toolType()).thenReturn(ToolType.PROXY);
    when(event.selectedRequestResponses()).thenReturn(List.of(pair));
    when(event.invocationType()).thenReturn(InvocationType.PROXY_INTERCEPT);
    assertTrue(menu.provideMenuItems(event).isEmpty());
  }
}
