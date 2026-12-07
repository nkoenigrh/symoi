import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { ToastProvider } from "./components/Toast";
import { StatusPage } from "./pages/StatusPage";
import { ServerDetailPage } from "./pages/server/ServerDetailPage";
import { ServersPage } from "./pages/ServersPage";
import { TasksPage } from "./pages/TasksPage";
import { SettingsPage } from "./pages/SettingsPage";
import { NetAnalysisPage } from "./pages/NetAnalysisPage";
import { ConsolePage } from "./pages/ConsolePage";
import { MacTracePage } from "./pages/MacTracePage";
import { TopologyPage } from "./pages/TopologyPage";
import { DiscoverPage } from "./pages/DiscoverPage";
import { EmptyState } from "./components/ui";
import { AuthProvider, useCan } from "./components/Auth";

/** Packet capture needs at least the operator role. */
function NetAnalysisRoute() {
  return useCan("operator") ? <NetAnalysisPage /> : <EmptyState title="Network analysis needs the operator role" />;
}

/** The console needs at least the operator role. */
function ConsoleRoute() {
  return useCan("operator") ? <ConsolePage /> : <EmptyState title="The console needs the operator role" />;
}

export default function App() {
  return (
    <ToastProvider>
      <BrowserRouter>
        <AuthProvider>
          <Routes>
            <Route element={<Layout />}>
              <Route index element={<StatusPage />} />
              <Route path="servers" element={<ServersPage />} />
              <Route path="servers/:id" element={<ServerDetailPage />} />
              <Route path="tasks" element={<TasksPage />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="console/:id" element={<ConsoleRoute />} />
              <Route path="network-analysis" element={<NetAnalysisRoute />} />
              <Route path="mac-trace" element={<MacTracePage />} />
              <Route path="topology" element={<TopologyPage />} />
              <Route path="discover" element={<DiscoverPage />} />
              <Route path="*" element={<EmptyState title="Page not found" />} />
            </Route>
          </Routes>
        </AuthProvider>
      </BrowserRouter>
    </ToastProvider>
  );
}
