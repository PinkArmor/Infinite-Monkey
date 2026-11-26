package extension;

import static org.mockito.Mockito.*;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.Http;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import java.awt.Font;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class BurpExtensionTest {
  @Test
  void registersOnlyManualTriggerAndUnloads() throws Exception {
    var api = mock(MontoyaApi.class, RETURNS_DEEP_STUBS);
    var http = mock(Http.class);
    when(api.http()).thenReturn(http);
    when(api.userInterface().currentDisplayFont())
        .thenReturn(new Font(Font.DIALOG, Font.PLAIN, 13));
    when(api.userInterface().currentEditorFont())
        .thenReturn(new Font(Font.MONOSPACED, Font.PLAIN, 12));
    new BurpExtension().initialize(api);
    verify(http, never()).sendRequest(any());
    verify(api.userInterface())
        .registerContextMenuItemsProvider(any(ContextMenuItemsProvider.class));
    verify(api.extension()).setName("Infinite Monkey v0.0");
    var unload = ArgumentCaptor.forClass(ExtensionUnloadingHandler.class);
    verify(api.extension()).registerUnloadingHandler(unload.capture());
    unload.getValue().extensionUnloaded();
    SwingUtilities.invokeAndWait(() -> {});
  }
}
