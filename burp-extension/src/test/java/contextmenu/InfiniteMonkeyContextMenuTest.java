package contextmenu;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JMenuItem;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;

class InfiniteMonkeyContextMenuTest {
  @Test
  void onlyClickSubmitsExactMultiSelection() throws Exception {
    ContextMenuEvent event = mock(ContextMenuEvent.class);
    var first = mock(HttpRequestResponse.class);
    var second = mock(HttpRequestResponse.class);
    var selection = new ArrayList<>(List.of(first, second));
    when(event.selectedRequestResponses()).thenReturn(selection);
    List<List<HttpRequestResponse>> submissions = new ArrayList<>();
    SwingUtilities.invokeAndWait(
        () -> {
          var menu = new InfiniteMonkeyContextMenu(submissions::add).provideMenuItems(event);
          assertTrue(submissions.isEmpty());
          selection.clear();
          JMenuItem item = (JMenuItem) menu.getFirst();
          assertEquals("Send to Infinite Monkey", item.getText());
          item.doClick();
          assertEquals(List.of(List.of(first, second)), submissions);
        });
  }

  @Test
  void emptySelectionHasNoAction() {
    ContextMenuEvent event = mock(ContextMenuEvent.class);
    when(event.selectedRequestResponses()).thenReturn(List.of());
    assertTrue(new InfiniteMonkeyContextMenu(ignored -> fail()).provideMenuItems(event).isEmpty());
  }
}
