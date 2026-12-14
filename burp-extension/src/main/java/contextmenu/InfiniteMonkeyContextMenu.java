package contextmenu;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.InvocationType;
import java.awt.Component;
import java.util.List;
import java.util.function.Consumer;
import javax.swing.JMenuItem;

/** Opening a menu never submits traffic; only its action enqueues the selection. */
public final class InfiniteMonkeyContextMenu implements ContextMenuItemsProvider {
  private final Consumer<List<HttpRequestResponse>> submit;
  private final Consumer<List<HttpRequestResponse>> submitSequence;

  public InfiniteMonkeyContextMenu(Consumer<List<HttpRequestResponse>> submit) {
    this(submit, ignored -> {});
  }

  public InfiniteMonkeyContextMenu(
      Consumer<List<HttpRequestResponse>> submit,
      Consumer<List<HttpRequestResponse>> submitSequence) {
    this.submit = submit;
    this.submitSequence = submitSequence;
  }

  @Override
  public List<Component> provideMenuItems(ContextMenuEvent event) {
    ToolType tool = event.toolType();
    if (tool != ToolType.PROXY && tool != ToolType.REPEATER) return List.of();
    List<HttpRequestResponse> selected = List.copyOf(event.selectedRequestResponses());
    InvocationType type = event.invocationType();
    if (tool == ToolType.PROXY
        && type == InvocationType.PROXY_HISTORY
        && selected.size() >= 2
        && selected.size() <= 10) {
      if (selected.stream().anyMatch(pair -> pair == null || pair.request() == null))
        return List.of();
      JMenuItem sequence = new JMenuItem("Analyze selected sequence with Infinite Monkey...");
      sequence.addActionListener(ignored -> submitSequence.accept(selected));
      return List.of(sequence);
    }
    if (selected.size() > 1) return List.of();
    HttpRequestResponse pair;
    if (type == InvocationType.PROXY_HISTORY) {
      if (tool != ToolType.PROXY || selected.size() != 1) return List.of();
      pair = selected.getFirst();
    } else if (type == InvocationType.MESSAGE_VIEWER_REQUEST
        || type == InvocationType.MESSAGE_VIEWER_RESPONSE
        || type == InvocationType.MESSAGE_EDITOR_REQUEST
        || type == InvocationType.MESSAGE_EDITOR_RESPONSE) {
      pair =
          event
              .messageEditorRequestResponse()
              .map(editor -> editor.requestResponse())
              .orElseGet(() -> selected.size() == 1 ? selected.getFirst() : null);
    } else return List.of();
    if (pair == null || pair.request() == null) return List.of();
    JMenuItem send = new JMenuItem("Send to Infinite Monkey");
    send.addActionListener(ignored -> submit.accept(List.of(pair)));
    return List.of(send);
  }
}
