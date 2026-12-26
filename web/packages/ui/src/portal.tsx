import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react';
import { createPortal } from 'react-dom';

export const DEFAULT_PORTAL_ROOT_ID = 'gag-ui-portal-root';

const GagPortalContext = createContext<HTMLElement | null>(null);

export interface GagPortalProviderProps {
  container?: HTMLElement | null;
  portalId?: string;
  children: ReactNode;
}

/**
 * Single stable top-level Portal root shared across <GlobalAskBar>,
 * <AgentComposer>, <UsageRing>, <SkillPicker>, and hover preview cards
 * (FUN-124 §2.3.3).
 */
export function GagPortalProvider({
  container,
  portalId = DEFAULT_PORTAL_ROOT_ID,
  children,
}: GagPortalProviderProps) {
  const [resolvedRoot, setResolvedRoot] = useState<HTMLElement | null>(
    container ?? null,
  );

  useEffect(() => {
    if (container) {
      setResolvedRoot(container);
      return;
    }
    if (typeof document === 'undefined') {
      return;
    }
    let existing = document.getElementById(portalId);
    if (!existing) {
      existing = document.createElement('div');
      existing.id = portalId;
      existing.setAttribute('data-gag-portal-root', 'true');
      document.body.appendChild(existing);
    }
    setResolvedRoot(existing);
  }, [container, portalId]);

  return (
    <GagPortalContext.Provider value={resolvedRoot}>
      {children}
    </GagPortalContext.Provider>
  );
}

export function useGagPortalRoot(): HTMLElement | null {
  return useContext(GagPortalContext);
}

export interface GagPortalProps {
  children: ReactNode;
  container?: HTMLElement | null;
}

export function GagPortal({ children, container }: GagPortalProps) {
  const contextRoot = useGagPortalRoot();
  const target = container ?? contextRoot;
  if (!target || typeof document === 'undefined') {
    return <>{children}</>;
  }
  return createPortal(children, target);
}

/**
 * Tracks OS prefers-reduced-motion via matchMedia and propagates it as
 * `data-reduced-motion="true"` on the root container so component CSS
 * remains 100% container-driven (FUN-122 §3.1.5).
 */
export function useReducedMotion(explicit?: boolean): boolean {
  const [reduced, setReduced] = useState<boolean>(Boolean(explicit));

  useEffect(() => {
    if (explicit !== undefined) {
      setReduced(explicit);
      return;
    }
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReduced(mq.matches);
    const handler = (event: MediaQueryListEvent) => {
      setReduced(event.matches);
    };
    mq.addEventListener('change', handler);
    return () => {
      mq.removeEventListener('change', handler);
    };
  }, [explicit]);

  return reduced;
}
