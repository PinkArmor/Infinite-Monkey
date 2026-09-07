package contextmenu;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import java.awt.Component;
import java.util.List;
import java.util.function.Consumer;
import javax.swing.JMenuItem;

/** Opening a menu never submits traffic; only its action enqueues the selection. */
public final class InfiniteMonkeyContextMenu implements ContextMenuItemsProvider {
  private final Consumer<List<HttpRequestResponse>> submit;

  public InfiniteMonkeyContextMenu(Consumer<List<HttpRequestResponse>> submit) {
    this.submit = submit;
  }

  @Override
  public List<Component> provideMenuItems(ContextMenuEvent event) {
    List<HttpRequestResponse> selection = List.copyOf(event.selectedRequestResponses());
    if (selection.isEmpty()) return List.of();
    JMenuItem send = new JMenuItem("Send to Infinite Monkey");
    send.addActionListener(ignored -> submit.accept(selection));
    return List.of(send);
  }
}
