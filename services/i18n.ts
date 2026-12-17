// Bilingual EN/ES console strings.
//
// Coverage is honest and partial by design: core navigation, header,
// login, page titles, and common labels/actions are translated. Deep
// per-view body copy that has no entry below falls back to English
// (t() returns the English source string), so nothing renders blank or
// as a raw key. Add entries here to extend coverage; keys are the exact
// English strings used in the UI.
import { useSyncExternalStore } from 'react';

export type Language = 'en' | 'es';

const STORAGE_KEY = 'eoh_language';
const listeners = new Set<() => void>();

function readStored(): Language {
  try {
    return localStorage.getItem(STORAGE_KEY) === 'es' ? 'es' : 'en';
  } catch {
    return 'en';
  }
}

let current: Language = readStored();

export function getLanguage(): Language {
  return current;
}

export function setLanguage(lang: Language) {
  current = lang;
  try {
    localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    // Storage unavailable (private mode): language still applies live.
  }
  document.documentElement.lang = lang;
  listeners.forEach((fn) => fn());
}

function subscribe(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/** React hook: re-renders the component when the language toggles. */
export function useLanguage(): Language {
  return useSyncExternalStore(subscribe, getLanguage, getLanguage);
}

const ES: Record<string, string> = {
  // Sidebar navigation
  'HORUS COMMAND': 'COMANDO HORUS',
  'HORUS SUITE': 'SUITE HORUS',
  'HORUS INCIDENT GRAPH': 'GRAFO DE INCIDENTES HORUS',
  'HORUS SOC': 'SOC HORUS',
  'HORUS HUNT': 'CAZA HORUS',
  'HORUS AUTOMATE (SOAR)': 'AUTOMATIZACIÓN HORUS (SOAR)',
  'HORUS EXPOSURE': 'EXPOSICIÓN HORUS',
  'HORUS ASSETS': 'ACTIVOS HORUS',
  'HORUS INTELLIGENCE': 'INTELIGENCIA HORUS',
  'HORUS COMPLIANCE': 'CUMPLIMIENTO HORUS',
  'HORUS ORACLE AI': 'ORÁCULO IA HORUS',
  'SEARCH & ANALYTICS': 'BÚSQUEDA Y ANÁLISIS',
  'Horus Search & HQL': 'Búsqueda Horus y HQL',
  'Investigation Timeline': 'Línea de tiempo de investigación',
  'Attack Discovery & ML': 'Descubrimiento de ataques y ML',
  'Entity Analytics & UEBA': 'Análisis de entidades y UEBA',
  'Live Query': 'Consulta en vivo',
  'Detections & Code': 'Detecciones y código',
  'Suppression & Filters': 'Supresión y filtros',
  'Horus Visualize': 'Visualización Horus',
  'Data Health & Schema': 'Salud de datos y esquema',
  'Content Marketplace': 'Mercado de contenido',
  'SECURITY MODULES': 'MÓDULOS DE SEGURIDAD',
  'Security Events': 'Eventos de seguridad',
  'File Integrity (FIM)': 'Integridad de archivos (FIM)',
  'MITRE ATT&CK Matrix': 'Matriz MITRE ATT&CK',
  'SCA CIS Hardening': 'Endurecimiento SCA CIS',
  'Footholds & Canaries': 'Persistencia y canarios',
  'Web & DNS Shield': 'Escudo web y DNS',
  'AGENTS & FLEET': 'AGENTES Y FLOTA',
  'All Endpoints & Agents': 'Todos los endpoints y agentes',
  'IDENTITY & ACCESS': 'IDENTIDAD Y ACCESO',
  'Users & Identities': 'Usuarios e identidades',
  'Roles & RBAC': 'Roles y RBAC',
  'Access Policies': 'Políticas de acceso',
  'DETECTION ENGINE': 'MOTOR DE DETECCIÓN',
  'Detection Rules': 'Reglas de detección',
  'Log Decoders': 'Decodificadores de registros',
  'CDB Lookup Lists': 'Listas de búsqueda CDB',
  'TOOLS & DEV': 'HERRAMIENTAS Y DESARROLLO',
  'Dev & Rule Tester': 'Desarrollo y probador de reglas',
  'ADMIN & SETTINGS': 'ADMINISTRACIÓN Y AJUSTES',
  'My Account': 'Mi cuenta',
  'Branding & Whitelabel': 'Marca y marca blanca',
  'Integrations & LDAPS': 'Integraciones y LDAPS',
  'System Config': 'Configuración del sistema',
  'API Keys': 'Claves API',
  'Collapse Sidebar': 'Contraer barra lateral',
  'Expand Sidebar': 'Expandir barra lateral',
  'CYBER DEFENSE': 'DEFENSA CIBERNÉTICA',

  // Header
  'Search CVEs, rules, IP, agents...': 'Buscar CVE, reglas, IP, agentes...',
  'Agents': 'Agentes',
  'Vulnerabilities': 'Vulnerabilidades',
  'Security Alerts': 'Alertas de seguridad',
  'Critical Alerts': 'Alertas críticas',
  'Clear': 'Limpiar',
  'No unread critical alerts': 'Sin alertas críticas sin leer',
  'Appearance Mode': 'Modo de apariencia',
  'Dark Mode': 'Modo oscuro',
  'Light Mode': 'Modo claro',
  'System Auto': 'Automático del sistema',
  'Change UI Theme': 'Cambiar tema de la interfaz',
  'Enterprise Integrations & LDAPS': 'Integraciones empresariales y LDAPS',
  'System Settings': 'Ajustes del sistema',
  'Log Out': 'Cerrar sesión',
  'No data yet': 'Sin datos todavía',
  'Language / Idioma': 'Idioma / Language',

  // Login
  'Dark': 'Oscuro',
  'Light': 'Claro',
  'System': 'Sistema',
  'SECURITY CONSOLE': 'CONSOLA DE SEGURIDAD',
  'Security operations console': 'Consola de operaciones de seguridad',
  'Operator Sign In': 'Inicio de sesión del operador',
  'Register Account': 'Registrar cuenta',
  'Full Name / Operator ID': 'Nombre completo / ID de operador',
  'Email Address': 'Correo electrónico',
  'Password': 'Contraseña',
  'Create Operator Account': 'Crear cuenta de operador',
  'Authenticate & Access Horus Console': 'Autenticarse y acceder a la consola Horus',
  'Please enter your email address.': 'Ingrese su correo electrónico.',
  'Please enter your password.': 'Ingrese su contraseña.',

  // Common actions / labels
  'Save': 'Guardar',
  'Cancel': 'Cancelar',
  'Close': 'Cerrar',
  'Delete': 'Eliminar',
  'Search': 'Buscar',
  'Refresh': 'Actualizar',
  'Dismiss': 'Descartar',
  'Deploy Agent': 'Desplegar agente',
  'Agents Management': 'Gestión de agentes',
  'Action completed.': 'Acción completada.',
  'An Error Occurred': 'Ocurrió un error',
  'Saved.': 'Guardado.',
  'Deleted.': 'Eliminado.',

  // Page titles (PageHeader)
  'HORUS COMMAND — Threat Hunting & Global Security Operations': 'COMANDO HORUS — Caza de amenazas y operaciones globales de seguridad',
  'HORUS INCIDENT GRAPH — Cross-Domain Correlated Attack Graph': 'GRAFO DE INCIDENTES HORUS — Grafo de ataques correlacionados',
  'HORUS SOC — Analyst Incident Queues & Case Management': 'SOC HORUS — Colas de incidentes y gestión de casos',
  'HORUS AUTOMATE — SOAR Visual Playbook Engine': 'AUTOMATIZACIÓN HORUS — Motor visual de playbooks SOAR',
  'HORUS ORACLE — AI Security Assistant & Root Cause Summarizer': 'ORÁCULO HORUS — Asistente de seguridad con IA',
  'HORUS COMPLIANCE — Security Framework Audit Dashboard': 'CUMPLIMIENTO HORUS — Panel de auditoría de marcos de seguridad',
  'HORUS SEARCH & ANALYTICS — Enterprise Distributed Security Query Engine': 'BÚSQUEDA Y ANÁLISIS HORUS — Motor de consultas de seguridad',
  'HORUS INVESTIGATION TIMELINE — Unified Chronological Threat Workspace': 'LÍNEA DE TIEMPO HORUS — Espacio cronológico de amenazas',
  'HORUS ATTACK DISCOVERY & ML SECURITY ANALYTICS': 'DESCUBRIMIENTO DE ATAQUES HORUS Y ANÁLISIS ML',
  'HORUS ENTITY ANALYTICS & UEBA — Behavioral Risk Scoring & Peer Group Baselines': 'ANÁLISIS DE ENTIDADES HORUS Y UEBA — Riesgo conductual',
  'HORUS LIVE QUERY — Real-Time Fleet Osquery Interrogation Engine': 'CONSULTA EN VIVO HORUS — Interrogación Osquery en tiempo real',
  'HORUS DETECTION ENGINE & DETECTION-AS-CODE (DAC)': 'MOTOR DE DETECCIÓN HORUS Y DETECCIÓN COMO CÓDIGO (DAC)',
  'ALERT SUPPRESSION, SECURITY EXCEPTIONS & INGESTION FILTERING': 'SUPRESIÓN DE ALERTAS, EXCEPCIONES DE SEGURIDAD Y FILTRADO',
  'HORUS VISUALIZE & SOC DASHBOARD SUITE': 'VISUALIZACIÓN HORUS Y PANELES SOC',
  'DATA MANAGEMENT, INGESTION HEALTH & RETENTION LIFECYCLE': 'GESTIÓN DE DATOS, SALUD DE INGESTA Y RETENCIÓN',
  'CYVERAX SECURITY CONTENT PACKS & MARKETPLACE': 'PAQUETES DE CONTENIDO CYVERAX Y MERCADO',
  'Security Events Log': 'Registro de eventos de seguridad',
  'Vulnerability Management & CVEs': 'Gestión de vulnerabilidades y CVE',
  'File Integrity Monitoring (FIM)': 'Monitoreo de integridad de archivos (FIM)',
  'MITRE ATT&CK Framework Analysis': 'Análisis del marco MITRE ATT&CK',
  'SCA - CIS Hardening & Security Configuration Assessment': 'SCA - Endurecimiento CIS y evaluación de configuración',
  'Persistent Footholds & Ransomware Canary Traps': 'Persistencia y trampas canario anti-ransomware',
  'Web Threat Shield, DNS Filtering & Threat Intel Hash Database': 'Escudo web, filtrado DNS e inteligencia de hashes',
  'User Account Management': 'Gestión de cuentas de usuario',
  'Role-Based Access Control (RBAC)': 'Control de acceso basado en roles (RBAC)',
  'Access Control Policies': 'Políticas de control de acceso',
  'Rules Management': 'Gestión de reglas',
  'CDB Lists & IP Blacklist / Whitelist Firewall Management': 'Listas CDB y gestión de listas negras/blancas de IP',
  'Developer & Security Testing Suite': 'Suite de desarrollo y pruebas de seguridad',
  'Custom Branding & Whitelabel Settings': 'Marca personalizada y marca blanca',
  'System Configuration': 'Configuración del sistema',
  'API Credentials & Documentation': 'Credenciales API y documentación',
};

/** Translate an English UI string; untranslated strings stay English. */
export function t(text: string): string {
  if (current === 'en') return text;
  return ES[text] ?? text;
}
