import { Layout } from "@/components/layout/Layout";
import {
  AppStateContext,
  type AppStore,
  INITIAL_STATE,
  type ProtectionSettings,
  type ScanRecord,
} from "@/lib/securebrowse-data";
import FullDetailsPage from "@/pages/FullDetailsPage";
import HomePage from "@/pages/HomePage";
import LogsPage from "@/pages/LogsPage";
import ScanPage from "@/pages/ScanPage";
import SettingsPage from "@/pages/SettingsPage";
import WarningPage from "@/pages/WarningPage";
import {
  Outlet,
  RouterProvider,
  createRootRoute,
  createRoute,
  createRouter,
  useRouterState,
} from "@tanstack/react-router";
import { useMemo, useState } from "react";

function RootLayout() {
  const pathname = useRouterState({ select: (s) => s.location.pathname });

  // The full details page is a full-screen desktop surface, so it renders
  // outside the compact extension popup shell.
  if (pathname === "/details") {
    return <Outlet />;
  }

  return (
    <Layout>
      <Outlet />
    </Layout>
  );
}

const rootRoute = createRootRoute({ component: RootLayout });

const homeRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: HomePage,
});

const scanRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/scan",
  component: ScanPage,
});

const logsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/logs",
  component: LogsPage,
});

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/settings",
  component: SettingsPage,
});

const warningRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/warning",
  component: WarningPage,
});

const detailsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/details",
  component: FullDetailsPage,
});

const routeTree = rootRoute.addChildren([
  homeRoute,
  scanRoute,
  logsRoute,
  settingsRoute,
  warningRoute,
  detailsRoute,
]);

const router = createRouter({ routeTree });

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}

export default function App() {
  const [protectionEnabled, setProtectionEnabled] = useState(
    INITIAL_STATE.protectionEnabled,
  );
  const [history, setHistory] = useState<ScanRecord[]>(INITIAL_STATE.history);
  const [settings, setSettings] = useState<ProtectionSettings>(
    INITIAL_STATE.settings,
  );

  const store = useMemo<AppStore>(
    () => ({
      protectionEnabled,
      history,
      settings,
      currentSite: INITIAL_STATE.currentSite,
      setProtectionEnabled,
      updateSettings: (patch) => setSettings((prev) => ({ ...prev, ...patch })),
      addScan: (record) => setHistory((prev) => [record, ...prev]),
      clearHistory: () => setHistory([]),
    }),
    [protectionEnabled, history, settings],
  );

  return (
    <AppStateContext.Provider value={store}>
      <RouterProvider router={router} />
    </AppStateContext.Provider>
  );
}
