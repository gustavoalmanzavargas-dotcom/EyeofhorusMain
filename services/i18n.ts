// Bilingual EN/ES console strings.
//
// Coverage: core navigation, header, login, page titles, shared
// components (Table headers/empty state, Modal titles, toasts), and the
// deep copy of the dashboard, agents, account, Cyverax suites,
// compliance, and advanced-protection additions views. Remaining
// per-view body copy with no entry below falls back to English
// (t() returns the English source string), so nothing renders blank or
// as a raw key. Add entries here to extend coverage; keys are the exact
// English strings used in the UI.
//
// Spanish style: neutral Latin-American professional Spanish, usted
// form for instructions. Established technical terms stay as-is where
// Spanish-speaking SOC teams actually use them (endpoint, playbook,
// canary -> canario is translated; SIEM/EDR/XDR/SOAR/UEBA acronyms and
// product names are not translated). Avoid calques: "deploy" is
// instalar/implementar (not desplegar), "hardening" is refuerzo de
// configuración (not endurecimiento), "data health" is estado de los
// datos (not salud de datos), "shield" is protección (not escudo).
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
  'HORUS HUNT': 'CAZA DE AMENAZAS HORUS',
  'HORUS AUTOMATE (SOAR)': 'AUTOMATIZACIÓN HORUS (SOAR)',
  'HORUS EXPOSURE': 'EXPOSICIÓN HORUS',
  'HORUS ASSETS': 'ACTIVOS HORUS',
  'HORUS INTELLIGENCE': 'INTELIGENCIA HORUS',
  'HORUS COMPLIANCE': 'CUMPLIMIENTO HORUS',
  'HORUS ORACLE AI': 'ORÁCULO IA HORUS',
  'SEARCH & ANALYTICS': 'BÚSQUEDA Y ANÁLISIS',
  'Horus Search & HQL': 'Búsqueda Horus y HQL',
  'Investigation Timeline': 'Línea de tiempo de la investigación',
  'Attack Discovery & ML': 'Detección de ataques y ML',
  'Entity Analytics & UEBA': 'Análisis de entidades y UEBA',
  'Live Query': 'Consulta en vivo',
  'Detections & Code': 'Detecciones y código',
  'Suppression & Filters': 'Supresión y filtros',
  'Horus Visualize': 'Visualización Horus',
  'Data Health & Schema': 'Estado de los datos y esquema',
  'Content Marketplace': 'Catálogo de contenido',
  'SECURITY MODULES': 'MÓDULOS DE SEGURIDAD',
  'Security Events': 'Eventos de seguridad',
  'File Integrity (FIM)': 'Integridad de archivos (FIM)',
  'MITRE ATT&CK Matrix': 'Matriz MITRE ATT&CK',
  'SCA CIS Hardening': 'SCA: refuerzo CIS',
  'Footholds & Canaries': 'Persistencia y canarios',
  'Web & DNS Shield': 'Protección web y DNS',
  'AGENTS & FLEET': 'AGENTES Y PARQUE',
  'All Endpoints & Agents': 'Todos los endpoints y agentes',
  'IDENTITY & ACCESS': 'IDENTIDAD Y ACCESO',
  'Users & Identities': 'Usuarios e identidades',
  'Roles & RBAC': 'Roles y RBAC',
  'Access Policies': 'Políticas de acceso',
  'DETECTION ENGINE': 'MOTOR DE DETECCIÓN',
  'Detection Rules': 'Reglas de detección',
  'Log Decoders': 'Decodificadores de registros',
  'CDB Lookup Lists': 'Listas de consulta CDB',
  'TOOLS & DEV': 'HERRAMIENTAS Y DESARROLLO',
  'Dev & Rule Tester': 'Desarrollo y prueba de reglas',
  'ADMIN & SETTINGS': 'ADMINISTRACIÓN Y CONFIGURACIÓN',
  'My Account': 'Mi cuenta',
  'Cyverax Suites & Services': 'Suites y servicios Cyverax',
  'Advanced Protection Additions': 'Protección avanzada adicional',
  'Branding & Whitelabel': 'Marca y marca blanca',
  'Integrations & LDAPS': 'Integraciones y LDAPS',
  'System Config': 'Configuración del sistema',
  'API Keys': 'Claves de API',
  'Collapse Sidebar': 'Contraer barra lateral',
  'Expand Sidebar': 'Expandir barra lateral',
  'Collapse sidebar': 'Contraer barra lateral',
  'Expand sidebar': 'Expandir barra lateral',
  'CYBER DEFENSE': 'DEFENSA CIBERNÉTICA',

  // Header
  'Search CVEs, rules, IP, agents...': 'Buscar CVE, reglas, IP, agentes...',
  'Agents': 'Agentes',
  'Vulnerabilities': 'Vulnerabilidades',
  'Security Alerts': 'Alertas de seguridad',
  'Critical Alerts': 'Alertas críticas',
  'Clear': 'Borrar',
  'No unread critical alerts': 'No hay alertas críticas sin leer',
  'Appearance Mode': 'Apariencia',
  'Dark Mode': 'Modo oscuro',
  'Light Mode': 'Modo claro',
  'System Auto': 'Según el sistema',
  'Change UI Theme': 'Cambiar el tema de la interfaz',
  'Enterprise Integrations & LDAPS': 'Integraciones empresariales y LDAPS',
  'System Settings': 'Configuración del sistema',
  'Log Out': 'Cerrar sesión',
  'No data yet': 'Aún no hay datos',
  'Language / Idioma': 'Idioma / Language',
  'Instance': 'Instancia',
  'No matching items found for': 'Sin resultados para',
  'Lvl': 'Nivel',

  // Login
  'Dark': 'Oscuro',
  'Light': 'Claro',
  'System': 'Sistema',
  'SECURITY CONSOLE': 'CONSOLA DE SEGURIDAD',
  'Security operations console': 'Consola de operaciones de seguridad',
  'Operator Sign In': 'Iniciar sesión',
  'Register Account': 'Crear cuenta',
  'Full Name / Operator ID': 'Nombre completo / ID de operador',
  'Email Address': 'Correo electrónico',
  'Password': 'Contraseña',
  'Create Operator Account': 'Crear cuenta de operador',
  'Authenticate & Access Horus Console': 'Iniciar sesión en la consola Horus',
  'Please enter your email address.': 'Ingrese su correo electrónico.',
  'Please enter your password.': 'Ingrese su contraseña.',
  'Authentication failed. Please check your credentials and try again.':
    'La autenticación falló. Verifique sus credenciales e inténtelo de nuevo.',
  'e.g. SOC Analyst': 'p. ej., Analista SOC',
  'operator@company.com': 'operador@empresa.com',

  // Common actions / labels / statuses
  'Save': 'Guardar',
  'Cancel': 'Cancelar',
  'Close': 'Cerrar',
  'Delete': 'Eliminar',
  'Search': 'Buscar',
  'Refresh': 'Actualizar',
  'Dismiss': 'Descartar',
  'Hide': 'Ocultar',
  'Show': 'Mostrar',
  'Deploy Agent': 'Instalar agente',
  'Agents Management': 'Gestión de agentes',
  'Action completed.': 'Acción completada.',
  'An Error Occurred': 'Ocurrió un error',
  'Saved.': 'Guardado.',
  'Deleted.': 'Eliminado.',
  'No data available': 'No hay datos disponibles',
  'Status': 'Estado',
  'Name': 'Nombre',
  'Description': 'Descripción',
  'Type': 'Tipo',
  'Category': 'Categoría',
  'Severity': 'Gravedad',
  'Priority': 'Prioridad',
  'Actions': 'Acciones',
  'Action': 'Acción',
  'Version': 'Versión',
  'User': 'Usuario',
  'Vendor': 'Fabricante',
  'Package': 'Paquete',
  'State': 'Estado',
  'Total': 'Total',
  'Used': 'Usado',
  'configured': 'configurado',
  'not configured': 'sin configurar',
  'NOT configured': 'SIN configurar',
  'disabled': 'desactivado',
  'never': 'nunca',
  'done': 'listo',
  'passed': 'aprobada',
  'FAILED': 'FALLÓ',
  'compliant': 'cumple',

  // Table headers (shared Table component, all views)
  'Full Name': 'Nombre completo',
  'Assigned Role': 'Rol asignado',
  'Role Name': 'Nombre del rol',
  'Attached Policies': 'Políticas asociadas',
  'Policy ID': 'ID de política',
  'Target Resource': 'Recurso objetivo',
  'Agent ID': 'ID del agente',
  'IP Address': 'Dirección IP',
  'OS': 'Sistema operativo',
  'Last Seen': 'Última conexión',
  'Date Added': 'Fecha de alta',
  'Time': 'Hora',
  'Agent': 'Agente',
  'Agent name': 'Nombre del agente',
  'Technique': 'Técnica',
  'Tactic': 'Táctica',
  'Level': 'Nivel',
  'Rule ID': 'ID de regla',
  'Case ID': 'ID del caso',
  'Incident Title': 'Título del incidente',
  'SLA Target': 'Objetivo de SLA',
  'Assigned Analyst': 'Analista asignado',
  'Cores': 'Núcleos',
  'Threads': 'Hilos',
  'Interface': 'Interfaz',
  'Address': 'Dirección',
  'MAC': 'MAC',
  'Gateway': 'Puerta de enlace',
  'PID': 'PID',
  'Key Path / OS Config Path': 'Ruta de clave / configuración del SO',
  'Value Name / Directive': 'Nombre del valor / directiva',
  'Value Data / Setting': 'Datos del valor / ajuste',
  'Value Type': 'Tipo de valor',
  'Security Status': 'Estado de seguridad',
  'Group / Tags': 'Grupo / etiquetas',
  'Decoder Name': 'Nombre del decodificador',
  'Parent': 'Padre',
  'Timestamp': 'Marca de tiempo',
  'Rule Description': 'Descripción de la regla',
  'MITRE ATT&CK': 'MITRE ATT&CK',
  'CVE ID': 'ID de CVE',
  'Affected Agents': 'Agentes afectados',
  'Remediation': 'Corrección',
  'Event Type': 'Tipo de evento',
  'File Path': 'Ruta del archivo',
  'Alert Volume': 'Volumen de alertas',
  'Key Name': 'Nombre de la clave',
  'Token Prefix': 'Prefijo del token',
  'Created Date': 'Fecha de creación',
  'Last Active': 'Última actividad',
  'CIS Control ID': 'ID de control CIS',
  'Security Control Title': 'Título del control de seguridad',
  'Target Host': 'Host objetivo',
  'Remediation Action': 'Acción de corrección',
  'Host Agent': 'Agente del host',
  'Mechanism & Location': 'Mecanismo y ubicación',
  'Target Executable Path': 'Ruta del ejecutable objetivo',
  'Threat Score': 'Puntuación de amenaza',
  'MITRE Technique': 'Técnica MITRE',
  'Honeypot Trap File Path': 'Ruta del archivo trampa (honeypot)',
  'Trap Type': 'Tipo de trampa',
  'Last Verification': 'Última verificación',
  'Endpoint Host': 'Host del endpoint',
  'Domain Queried': 'Dominio consultado',
  'Shield Filter Action': 'Acción del filtro de protección',
  'Filename': 'Nombre de archivo',
  'Classification': 'Clasificación',
  'Reputation Score': 'Puntuación de reputación',
  'MD5 Hash': 'Hash MD5',
  'SHA256 Hash': 'Hash SHA256',
  'First Discovered': 'Primera detección',

  // Modal titles (shared Modal component, all views)
  'Create User Account': 'Crear cuenta de usuario',
  'Create Security Role': 'Crear rol de seguridad',
  'Create Security Policy': 'Crear política de seguridad',
  'Agent Registered': 'Agente registrado',
  'Deploy New Security Agent': 'Instalar nuevo agente de seguridad',
  'Create New Detection Rule': 'Crear nueva regla de detección',
  'Create New SOC Security Incident Case': 'Crear nuevo caso de incidente SOC',
  'Create Alert Suppression Rule': 'Crear regla de supresión de alertas',
  'Authorize Security Exception': 'Autorizar excepción de seguridad',
  'Record Forensic Observation to Timeline': 'Registrar observación forense en la línea de tiempo',
  'Add Log Decoder': 'Agregar decodificador de registros',
  'Create CDB List': 'Crear lista CDB',
  'Security Event Details': 'Detalles del evento de seguridad',
  'Log Security Incident': 'Registrar incidente de seguridad',
  'Add FIM File Event': 'Agregar evento de archivo FIM',
  'XDR Active Threat Response & Remediation': 'Respuesta activa XDR y corrección',
  'Delete User': 'Eliminar usuario',
  'Delete Case': 'Eliminar caso',
  'Acknowledges this event (record is preserved)': 'Reconoce este evento (el registro se conserva)',
  'Patch this package on the affected endpoint via the agent (verified after)':
    'Aplicar el parche a este paquete en el endpoint afectado mediante el agente (se verifica después)',
  'Unblock IP': 'Desbloquear IP',
  'Remove from Whitelist': 'Quitar de la lista de permitidos',
  'Lockdown endpoint network traffic': 'Aislar el tráfico de red del endpoint',
  'Generate Ingestion Key': 'Generar clave de ingesta',
  'Revoke Key': 'Revocar clave',
  'CIS Security Control Audit Details': 'Detalles de auditoría del control CIS',
  'Adjust Laser Intercept Velocity': 'Ajustar velocidad de interceptación',
  'Close Threat Map': 'Cerrar mapa de amenazas',

  // Page titles (PageHeader)
  'HORUS COMMAND — Threat Hunting & Global Security Operations': 'COMANDO HORUS — Caza de amenazas y operaciones globales de seguridad',
  'HORUS INCIDENT GRAPH — Cross-Domain Correlated Attack Graph': 'GRAFO DE INCIDENTES HORUS — Grafo de ataques correlacionados entre dominios',
  'HORUS SOC — Analyst Incident Queues & Case Management': 'SOC HORUS — Colas de incidentes y gestión de casos',
  'HORUS AUTOMATE — SOAR Visual Playbook Engine': 'AUTOMATIZACIÓN HORUS — Motor visual de playbooks SOAR',
  'HORUS ORACLE — AI Security Assistant & Root Cause Summarizer': 'ORÁCULO HORUS — Asistente de seguridad con IA y análisis de causa raíz',
  'HORUS COMPLIANCE — Security Framework Audit Dashboard': 'CUMPLIMIENTO HORUS — Panel de auditoría de marcos de cumplimiento',
  'HORUS SEARCH & ANALYTICS — Enterprise Distributed Security Query Engine': 'BÚSQUEDA Y ANÁLISIS HORUS — Motor distribuido de consultas de seguridad',
  'HORUS INVESTIGATION TIMELINE — Unified Chronological Threat Workspace': 'LÍNEA DE TIEMPO HORUS — Espacio cronológico unificado de amenazas',
  'HORUS ATTACK DISCOVERY & ML SECURITY ANALYTICS': 'DETECCIÓN DE ATAQUES HORUS Y ANÁLISIS DE SEGURIDAD CON ML',
  'HORUS ENTITY ANALYTICS & UEBA — Behavioral Risk Scoring & Peer Group Baselines': 'ANÁLISIS DE ENTIDADES HORUS Y UEBA — Riesgo conductual y líneas base',
  'HORUS LIVE QUERY — Real-Time Fleet Osquery Interrogation Engine': 'CONSULTA EN VIVO HORUS — Consulta Osquery del parque en tiempo real',
  'HORUS DETECTION ENGINE & DETECTION-AS-CODE (DAC)': 'MOTOR DE DETECCIÓN HORUS Y DETECCIÓN COMO CÓDIGO (DAC)',
  'ALERT SUPPRESSION, SECURITY EXCEPTIONS & INGESTION FILTERING': 'SUPRESIÓN DE ALERTAS, EXCEPCIONES DE SEGURIDAD Y FILTRADO DE INGESTA',
  'HORUS VISUALIZE & SOC DASHBOARD SUITE': 'VISUALIZACIÓN HORUS Y PANELES SOC',
  'DATA MANAGEMENT, INGESTION HEALTH & RETENTION LIFECYCLE': 'GESTIÓN DE DATOS, ESTADO DE LA INGESTA Y CICLO DE RETENCIÓN',
  'CYVERAX SECURITY CONTENT PACKS & MARKETPLACE': 'PAQUETES DE CONTENIDO DE SEGURIDAD CYVERAX Y CATÁLOGO',
  'Security Events Log': 'Registro de eventos de seguridad',
  'Vulnerability Management & CVEs': 'Gestión de vulnerabilidades y CVE',
  'File Integrity Monitoring (FIM)': 'Supervisión de integridad de archivos (FIM)',
  'MITRE ATT&CK Framework Analysis': 'Análisis del marco MITRE ATT&CK',
  'SCA - CIS Hardening & Security Configuration Assessment': 'SCA: refuerzo CIS y evaluación de la configuración de seguridad',
  'Persistent Footholds & Ransomware Canary Traps': 'Puntos de persistencia y canarios contra ransomware',
  'Web Threat Shield, DNS Filtering & Threat Intel Hash Database': 'Protección web, filtrado DNS y base de hashes de inteligencia',
  'User Account Management': 'Gestión de cuentas de usuario',
  'Role-Based Access Control (RBAC)': 'Control de acceso basado en roles (RBAC)',
  'Access Control Policies': 'Políticas de control de acceso',
  'Rules Management': 'Gestión de reglas',
  'CDB Lists & IP Blacklist / Whitelist Firewall Management': 'Listas CDB y listas de bloqueo/permiso de IP',
  'Developer & Security Testing Suite': 'Herramientas de desarrollo y pruebas de seguridad',
  'Custom Branding & Whitelabel Settings': 'Marca personalizada y marca blanca',
  'System Configuration': 'Configuración del sistema',
  'API Credentials & Documentation': 'Credenciales de API y documentación',

  // Dashboard
  'Refresh Dashboard Data': 'Actualizar datos del panel',
  'Total Alerts': 'Alertas totales',
  'Critical (Lvl 12+)': 'Críticas (nivel 12+)',
  'Auth Failures': 'Fallos de autenticación',
  'Alerts Level Evolution': 'Evolución del nivel de alertas',
  'No data yet — connect an agent to start collecting alerts.':
    'Aún no hay datos: conecte un agente para empezar a recopilar alertas.',
  'MITRE ATT&CK Framework': 'Marco MITRE ATT&CK',
  'Top 5 Agents by Volume': '5 agentes con más volumen',
  'Agents Activity Evolution': 'Evolución de la actividad de los agentes',
  'Latest Security Alerts': 'Alertas de seguridad recientes',
  'Agents by Status': 'Agentes por estado',
  'Agents by Operating System': 'Agentes por sistema operativo',
  'DNS Queries by Category': 'Consultas DNS por categoría',
  'DNS Queries by Action': 'Consultas DNS por acción',
  'Vulnerabilities by Severity': 'Vulnerabilidades por gravedad',
  'Cases by Status': 'Casos por estado',

  // Agents view
  'Host:': 'Host:',
  '• IP:': '• IP:',
  '• Key:': '• Clave:',
  'Run the install command on the host to connect the agent.':
    'Ejecute el comando de instalación en el host para conectar el agente.',
  'Copied!': '¡Copiado!',
  'Copy Command': 'Copiar comando',
  'Download Installer Script': 'Descargar script de instalación',
  'Verify & Finish Setup': 'Verificar y terminar',
  'Agent Name / Hostname': 'Nombre del agente / hostname',
  'e.g. production-k8s-01': 'p. ej., produccion-k8s-01',
  'Operating System': 'Sistema operativo',
  'Registering...': 'Registrando...',
  'Register Agent': 'Registrar agente',
  'AV signature status: checking…': 'Estado de las firmas antivirus: comprobando…',
  'AV signature status: not configured — no scanner/signature feed is connected yet, so no freshness data exists.':
    'Estado de las firmas antivirus: sin configurar; aún no hay escáner ni fuente de firmas conectada, por lo que no existen datos de actualización.',
  'Updates: no update server configured yet (separate system; set it via the agent-updates API).':
    'Actualizaciones: aún no hay servidor de actualizaciones configurado (sistema aparte; se configura mediante la API de actualizaciones de agentes).',
  'Last seen': 'Última conexión',
  'Never connected': 'Nunca se ha conectado',
  'Never reported': 'Nunca ha reportado',
  '· signatures stale/missing': '· firmas desactualizadas o ausentes',
  'Release Network Isolation': 'Liberar el aislamiento de red',
  'Lockdown Endpoint (Network Isolation)': 'Aislar el endpoint (aislamiento de red)',
  'Run agent security scan (requires a connected agent scanner)':
    'Ejecutar escaneo de seguridad del agente (requiere un escáner conectado)',
  'View System Inventory & Security Posture': 'Ver inventario del sistema y postura de seguridad',
  'Remove device (uninstalls the agent from the console)':
    'Retirar dispositivo (desinstala el agente desde la consola)',

  // My account
  'Membership Tier': 'Nivel de membresía',
  'No plan configured': 'Sin plan configurado',
  'Organization': 'Organización',
  'Authentication': 'Autenticación',
  'Local account': 'Cuenta local',
  'Primary Region': 'Región principal',
  'Membership': 'Membresía',
  'No subscription or membership plan is configured for this account.':
    'Esta cuenta no tiene suscripción ni plan de membresía configurado.',
  'Registered Agents': 'Agentes registrados',
  'agent': 'agente',
  'agents': 'agentes',
  'Connect an agent to start collecting telemetry.': 'Conecte un agente para empezar a recopilar telemetría.',
  'As returned by the server.': 'Según lo devuelto por el servidor.',

  // Cyverax suites view
  'Suite & Licensing': 'Suite y licencias',
  'Email Archive': 'Archivo de correo',
  'Tier 3 Backup': 'Copia de seguridad nivel 3',
  'Penetration Testing': 'Pruebas de penetración',
  'Suite': 'Suite',
  'Billable endpoints': 'Endpoints facturables',
  'Monthly total': 'Total mensual',
  'No suite assigned': 'Sin suite asignada',
  'Tenant / customer name': 'Nombre del cliente',
  'Assign Business': 'Asignar Business',
  'Assign Enterprise': 'Asignar Enterprise',
  'Billing export (CSV)': 'Exportar facturación (CSV)',
  'Business suite assigned (10 endpoints, $2,500/mo, $75/extra).':
    'Suite Business asignada (10 endpoints, $2,500/mes, $75 por endpoint extra).',
  'Enterprise suite assigned (50 endpoints, $4,500/mo, $55/extra).':
    'Suite Enterprise asignada (50 endpoints, $4,500/mes, $55 por endpoint extra).',
  'Mode:': 'Modo:',
  '· Devices:': '· Dispositivos:',
  '· Policies:': '· Políticas:',
  'Pending commands:': 'Comandos pendientes:',
  'Create enrollment code': 'Crear código de registro',
  'No MDM devices enrolled yet.': 'Aún no hay dispositivos MDM registrados.',
  'violations:': 'infracciones:',
  'last check-in': 'última conexión',
  'Archived messages:': 'Mensajes archivados:',
  'Active legal holds:': 'Retenciones legales activas:',
  'Journaling webhook:': 'Webhook de registro (journaling):',
  'Full-text search (from/to/subject/body)': 'Búsqueda de texto completo (de/para/asunto/cuerpo)',
  'Paste a raw .eml message to archive it': 'Pegue un mensaje .eml sin procesar para archivarlo',
  'Archive message': 'Archivar mensaje',
  'Schedule:': 'Programación:',
  'every': 'cada',
  'Backups:': 'Copias de seguridad:',
  '· Last run:': '· Última ejecución:',
  'Encryption key:': 'Clave de cifrado:',
  'S3 credentials:': 'Credenciales S3:',
  'Run backup now': 'Ejecutar copia ahora',
  'Encrypted backup completed.': 'Copia de seguridad cifrada completada.',
  'Schedule updated.': 'Programación actualizada.',
  'Disable schedule': 'Desactivar programación',
  'Enable daily schedule': 'Activar programación diaria',
  'restore test': 'prueba de restauración',
  'Restore test': 'Prueba de restauración',
  'Open findings:': 'Hallazgos abiertos:',
  'Next annual test due:': 'Próxima prueba anual:',
  'now (never run)': 'ahora (nunca ejecutada)',
  'Scope name': 'Nombre del alcance',
  'Targets, comma-separated hostnames/IPs': 'Objetivos: hostnames/IP separados por comas',
  'Create scope': 'Crear alcance',
  'Download report (Markdown)': 'Descargar informe (Markdown)',
  'No findings yet.': 'Aún no hay hallazgos.',
  'Remediation:': 'Corrección:',

  // Compliance view
  'Export Audit Report': 'Exportar informe de auditoría',
  'Generate All Documentation': 'Generar toda la documentación',
  '1. Select framework(s) & scan the whole host/system':
    '1. Seleccione el marco y escanee todo el host/sistema',
  'Run Compliance Scan': 'Ejecutar escaneo de cumplimiento',
  'Scanning host…': 'Escaneando el host…',
  'Select at least one framework first.': 'Seleccione primero al menos un marco.',
  'Evidence-based checks on this host + agent-reported inventory. NOT ASSESSED = no evidence collected, never a guessed score.':
    'Comprobaciones basadas en evidencia de este host y del inventario reportado por el agente. SIN EVALUAR = no se recopiló evidencia; nunca una puntuación inventada.',
  ' AI guidance: not configured (set GEMINI_API_KEY); built-in guidance is used and labelled.':
    ' Guía con IA: sin configurar (defina GEMINI_API_KEY); se usa la guía integrada y así se indica.',
  'No controls assessed yet': 'Aún no se ha evaluado ningún control',
  'GAPS TO CLOSE': 'BRECHAS POR CERRAR',
  'NO AUTOMATED GAPS': 'SIN BRECHAS AUTOMATIZADAS',
  'NOT ASSESSED': 'SIN EVALUAR',
  '2. What must be done — gap list': '2. Qué debe hacerse: lista de brechas',
  'No automated gaps in the selected frameworks. Manual-only controls below still require human evidence.':
    'No hay brechas automatizadas en los marcos seleccionados. Los controles manuales siguientes aún requieren evidencia humana.',
  'I can do that for you': 'Puedo hacerlo por usted',
  'MANUAL ACTION REQUIRED': 'ACCIÓN MANUAL REQUERIDA',
  'How do I fix this?': '¿Cómo lo corrijo?',
  'all checks & evidence': 'todas las comprobaciones y la evidencia',
  'Manual-only controls (human evidence / auditor required)':
    'Controles solo manuales (se requiere evidencia humana / auditor)',
  '3. Generated compliance documentation': '3. Documentación de cumplimiento generada',
  'SELF-ATTESTED': 'AUTODECLARADO',
  'Record attestation': 'Registrar declaración',

  // Advanced-protection additions view
  'Ransomware Canary': 'Canario contra ransomware',
  'Identity': 'Identidad',
  'Vuln & Patch': 'Vulnerabilidades y parches',
  'Dark Web': 'Web oscura',
  'Phishing & Training': 'Phishing y capacitación',
  'Shadow IT': 'TI en la sombra',
  'Monthly Report': 'Informe mensual',
  'Insurance Readiness': 'Preparación para ciberseguros',
  'Select agent…': 'Seleccione un agente…',
  'Ransomware canaries & rollback': 'Canarios contra ransomware y reversión',
  'Canary dirs (comma-separated, blank = agent defaults)':
    'Directorios canario (separados por comas; vacío = valores del agente)',
  'Deploy canaries (auto-isolate on)': 'Instalar canarios (aislamiento automático activado)',
  'Snapshot those paths': 'Crear instantánea de esas rutas',
  'Armed sets': 'Conjuntos activos',
  'Trigger events': 'Eventos de activación',
  'Snapshots': 'Instantáneas',
  'Rollback': 'Revertir',
  'No snapshots yet. Rollback restores only snapshotted paths.':
    'Aún no hay instantáneas. La reversión solo restaura las rutas incluidas en una instantánea.',
  'No canaries deployed yet.': 'Aún no hay canarios instalados.',
  'No canary events.': 'Sin eventos de canarios.',
  'Identity monitoring (AD / Microsoft 365)': 'Supervisión de identidad (AD / Microsoft 365)',
  'No connectors. Create one to get a webhook URL + secret.':
    'Sin conectores. Cree uno para obtener una URL de webhook y un secreto.',
  'Create webhook connector': 'Crear conector webhook',
  'Recent identity events': 'Eventos de identidad recientes',
  'No identity events received yet.': 'Aún no se han recibido eventos de identidad.',
  'Vulnerability scanning & patching (OSV + agent)': 'Escaneo de vulnerabilidades y parches (OSV + agente)',
  'Scan packages vs OSV': 'Escanear paquetes contra OSV',
  'Scans': 'Escaneos',
  'No scans yet.': 'Aún no hay escaneos.',
  'Patch jobs': 'Trabajos de parcheo',
  'No patch jobs yet. Patch from Vulnerability Management.':
    'Aún no hay trabajos de parcheo. Aplique parches desde Gestión de vulnerabilidades.',
  'Dark-web credential monitoring': 'Supervisión de credenciales en la web oscura',
  'Not configured — set a Have I Been Pwned API key. Nothing is checked until then.':
    'Sin configurar: defina una clave de API de Have I Been Pwned. Hasta entonces no se comprueba nada.',
  'HIBP API key (admin)': 'Clave de API de HIBP (administrador)',
  'Save API key': 'Guardar clave de API',
  'Domain to monitor (e.g. client.com)': 'Dominio a supervisar (p. ej., cliente.com)',
  'Add domain': 'Agregar dominio',
  'Check now': 'Comprobar ahora',
  'No monitored domains.': 'Sin dominios supervisados.',
  'No checks run.': 'Sin comprobaciones ejecutadas.',
  'Phishing simulation & training': 'Simulación de phishing y capacitación',
  'Template name': 'Nombre de la plantilla',
  'Subject': 'Asunto',
  'Body — use {{name}} and {{link}}': 'Cuerpo: use {{name}} y {{link}}',
  'Create template': 'Crear plantilla',
  'Campaign targets (comma-separated emails)': 'Destinatarios de la campaña (correos separados por comas)',
  'Launch to targets': 'Enviar a los destinatarios',
  'Campaigns': 'Campañas',
  'No campaigns yet.': 'Aún no hay campañas.',
  'Training': 'Capacitación',
  'No training modules. Create via API or ask your admin.':
    'Sin módulos de capacitación. Créelos mediante la API o pídaselo a su administrador.',
  'No completions recorded.': 'Sin finalizaciones registradas.',
  'Shadow-IT / asset discovery': 'Descubrimiento de TI en la sombra y activos',
  'Targets (IPs / CIDR /24+, comma-separated) — authorized networks only':
    'Objetivos (IP / CIDR /24+, separados por comas): solo redes autorizadas',
  'Run authorized scan': 'Ejecutar escaneo autorizado',
  'No assets discovered yet.': 'Aún no se han descubierto activos.',
  'Paste DNS/proxy log lines for SaaS discovery': 'Pegue líneas de registro DNS/proxy para descubrir SaaS',
  'Analyze logs': 'Analizar registros',
  'No SaaS discovered yet.': 'Aún no se ha descubierto SaaS.',
  'Monthly client value report': 'Informe mensual de valor para el cliente',
  'Client name': 'Nombre del cliente',
  'Email report to (optional, needs SMTP)': 'Enviar informe a (opcional, requiere SMTP)',
  'Generate now': 'Generar ahora',
  'Schedule monthly (1st)': 'Programar mensualmente (día 1)',
  'No schedules.': 'Sin programaciones.',
  'No reports generated yet.': 'Aún no se han generado informes.',
  'Cyber-insurance readiness': 'Preparación para ciberseguros',
  'Score: not assessed yet (no evidence/attestations).':
    'Puntuación: aún sin evaluar (sin evidencia ni declaraciones).',
  'Attest met': 'Declarar cumplido',
  'Attest not met': 'Declarar no cumplido',
  // Action labels shown in additions result messages
  'Deploy canaries': 'Instalar canarios',
  'Snapshot': 'Instantánea',
  'Create connector': 'Crear conector',
  'OSV scan': 'Escaneo OSV',
  'Save key': 'Guardar clave',
  'Check domain': 'Comprobar dominio',
  'Create+launch campaign': 'Crear y lanzar campaña',
  'Shadow scan': 'Escaneo de TI en la sombra',
  'SaaS discovery': 'Descubrimiento de SaaS',
  'Generate report': 'Generar informe',
  'Schedule monthly': 'Programar mensualmente',
};

/** Translate an English UI string; untranslated strings stay English. */
export function t(text: string): string {
  if (current === 'en') return text;
  return ES[text] ?? text;
}
