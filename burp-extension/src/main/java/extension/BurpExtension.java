package extension;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import config.ExtensionConfig;
import contextmenu.InfiniteMonkeyContextMenu;
import http.AiHttpClient;
import http.HttpTransactionExtractor;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.SwingUtilities;
import service.AnalysisSubmissionService;
import ui.InfiniteMonkeyTab;

public final class BurpExtension implements burp.api.montoya.BurpExtension {
  @Override
  public void initialize(MontoyaApi api) {
    api.extension().setName("Infinite Monkey v0.0");
    ExtensionConfig config = ExtensionConfig.fromEnvironment();
    AtomicReference<InfiniteMonkeyTab> tabReference = new AtomicReference<>();
    AtomicReference<Registration> tabRegistration = new AtomicReference<>();
    Runnable createTab =
        () -> {
          InfiniteMonkeyTab tab = new InfiniteMonkeyTab();
          tab.followBurpTheme(api.userInterface());
          tab.setConnectionInfo(
              config.backendUrl().toString(), config.requestTimeout(), config.maxBodyBytes());
          tabRegistration.set(api.userInterface().registerSuiteTab("Infinite Monkey", tab));
          tabReference.set(tab);
        };
    try {
      if (SwingUtilities.isEventDispatchThread()) createTab.run();
      else SwingUtilities.invokeAndWait(createTab);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("Interrupted while creating Infinite Monkey tab", e);
    } catch (java.lang.reflect.InvocationTargetException e) {
      throw new IllegalStateException("Could not create Infinite Monkey tab", e.getCause());
    }
    InfiniteMonkeyTab tab = tabReference.get();
    AnalysisSubmissionService submissions =
        new AnalysisSubmissionService(
            new HttpTransactionExtractor(config.maxBodyBytes()),
            new AiHttpClient(config),
            tab,
            api.logging(),
            api.http()::sendRequest);
    Registration menuRegistration =
        api.userInterface()
            .registerContextMenuItemsProvider(
                new InfiniteMonkeyContextMenu(submissions::submit, submissions::submitSequence));
    api.extension()
        .registerUnloadingHandler(
            () -> {
              menuRegistration.deregister();
              tab.close();
              submissions.close();
              SwingUtilities.invokeLater(() -> tabRegistration.get().deregister());
            });
    api.logging()
        .logToOutput(
            "[Infinite Monkey] v0.0 loaded. Select a Proxy or Repeater request and use Send to Infinite Monkey.");
  }
}
