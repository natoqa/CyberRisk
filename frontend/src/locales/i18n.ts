import i18n from 'i18next'
import { initReactI18next, useTranslation } from 'react-i18next'

const resources = {
  es: { translation: {
    overview: 'Resumen', vulnerabilities: 'Vulnerabilidades', assets: 'Activos',
    policy: 'Policy Lab', operations: 'Operaciones', research: 'Investigación',
    assistant: 'Asistente', signIn: 'Iniciar sesión', search: 'Buscar espacios de trabajo',
    priority: { CRITICAL: 'Crítica', HIGH: 'Alta', MEDIUM: 'Media', LOW: 'Baja', UNKNOWN: 'Indeterminada' },
    state: { CERTAIN: 'Cierta', RULED_OUT: 'Descartada', INDETERMINATE: 'Indeterminada',
      DRAFT: 'Borrador', IN_REVIEW: 'En revisión', APPROVED: 'Aprobada', ACTIVE: 'Activa',
      ARCHIVED: 'Archivada', PENDING: 'Pendiente', ACKNOWLEDGED: 'Reconocida', CLOSED: 'Cerrada',
      CONFIRMED: 'Confirmada', REVIEW: 'Revisión', ANALYSIS: 'En análisis', REMEDIATION: 'En remediación',
      VERIFICATION: 'En verificación', RESOLVED: 'Resuelta', REOPENED: 'Reabierta',
      MAINTENANCE: 'Mantenimiento', RETIRED: 'Retirado', SUCCESS: 'Correcto', FAILED: 'Error' },
    errors: { AUTHENTICATION_REQUIRED: 'Inicia sesión para acceder a este espacio.',
      INVALID_CREDENTIALS: 'El correo o la contraseña son incorrectos.',
      PERMISSION_DENIED: 'Tu cuenta no tiene acceso a este recurso.',
      NO_ACTIVE_POLICY: 'Activa una versión de política antes de guardar evaluaciones.',
      INVALID_POLICY: 'La política presenta objeciones formales de activación.',
      DATA_CONFLICT: 'Ya existe un registro con estos datos o la operación genera un conflicto.',
      DATABASE_UNAVAILABLE: 'La base de datos no está disponible.',
      SERVICE_UNAVAILABLE: 'El servicio no está disponible.', INVALID_CONTRACT: 'Revisa las entradas de la política.',
      VALIDATION_FAILED: 'Revisa los campos del formulario.', LOGIN_RATE_LIMITED: 'Demasiados intentos. Inténtalo más tarde.',
      INVALID_CVE_CSV: 'El CSV debe incluir cve_id,description y no contener CVE duplicados.',
      CVE_NOT_FOUND: 'El CVE no está en el catálogo local.',
    },
  } },
  en: { translation: {
    overview: 'Overview', vulnerabilities: 'Vulnerabilities', assets: 'Assets',
    policy: 'Policy Lab', operations: 'Operations', research: 'Research',
    assistant: 'Assistant', signIn: 'Sign in', search: 'Find a workspace',
    priority: { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', UNKNOWN: 'Undetermined' },
    state: { CERTAIN: 'Certain', RULED_OUT: 'Ruled out', INDETERMINATE: 'Indeterminate',
      DRAFT: 'Draft', IN_REVIEW: 'In review', APPROVED: 'Approved', ACTIVE: 'Active',
      ARCHIVED: 'Archived', PENDING: 'Pending', ACKNOWLEDGED: 'Acknowledged', CLOSED: 'Closed',
      CONFIRMED: 'Confirmed', REVIEW: 'Review', ANALYSIS: 'In analysis', REMEDIATION: 'In remediation',
      VERIFICATION: 'In verification', RESOLVED: 'Resolved', REOPENED: 'Reopened',
      MAINTENANCE: 'Maintenance', RETIRED: 'Retired', SUCCESS: 'Success', FAILED: 'Failed' },
    errors: { AUTHENTICATION_REQUIRED: 'Sign in to access this workspace.',
      INVALID_CREDENTIALS: 'The email or password is incorrect.',
      PERMISSION_DENIED: 'This resource is unavailable to your account.',
      NO_ACTIVE_POLICY: 'Activate a policy version before saving assessments.',
      INVALID_POLICY: 'Formal checks rejected activation of this policy.',
      DATA_CONFLICT: 'A record already exists or this operation conflicts with current data.',
      DATABASE_UNAVAILABLE: 'The database is unavailable.',
      SERVICE_UNAVAILABLE: 'The service is unavailable.', INVALID_CONTRACT: 'Check the policy inputs.',
      VALIDATION_FAILED: 'Check the fields in the form.', LOGIN_RATE_LIMITED: 'Too many attempts. Try again later.',
      INVALID_CVE_CSV: 'CSV requires cve_id,description and unique CVE identifiers.',
      CVE_NOT_FOUND: 'This CVE is absent from the local catalog.',
    },
  } },
}

void i18n.use(initReactI18next).init({
  resources, lng: localStorage.getItem('cyberrisk-language') ?? 'es', fallbackLng: 'es',
  interpolation: { escapeValue: false },
})

export function useCopy() {
  const { t, i18n: instance } = useTranslation()
  const language = instance.language.startsWith('en') ? 'en' : 'es'
  return {
    t, language,
    copy: (spanish: string, english: string) => language === 'es' ? spanish : english,
    number: (value: number, options?: Intl.NumberFormatOptions) => new Intl.NumberFormat(language === 'es' ? 'es-PE' : 'en-US', options).format(value),
    date: (value: string | null | undefined) => value ? new Intl.DateTimeFormat(language, { dateStyle: 'medium' }).format(new Date(value.length === 10 ? value + 'T12:00:00' : value)) : '—',
    changeLanguage: (next: 'es' | 'en') => { localStorage.setItem('cyberrisk-language', next); void instance.changeLanguage(next) },
  } as const
}

export default i18n
