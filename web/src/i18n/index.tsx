import { createContext, type ReactNode, useCallback, useContext, useEffect, useState } from "react"
import en from "./locales/en"
import pl from "./locales/pl"
import zh from "./locales/zh"

type TranslationKeys = keyof typeof en
type Translations = Record<TranslationKeys, string>

// Every language the UI speaks, keyed by its BCP 47 code, with its name
// as written in that language. Adding a language: a file in ./locales
// and an entry here. Detection, the language picker and the site's
// default language all follow this list.
const languages = {
  en: { name: "English", messages: en },
  zh: { name: "中文", messages: zh },
  pl: { name: "Polski", messages: pl },
} satisfies Record<string, { name: string; messages: Translations }>

type Locale = keyof typeof languages

export const localeOptions = Object.entries(languages).map(([code, l]) => ({ code: code as Locale, name: l.name }))

export function isLocale(v: unknown): v is Locale {
  return typeof v === "string" && Object.hasOwn(languages, v)
}

// The first of the browser's preferred languages the UI speaks, by its
// primary subtag (zh-TW → zh, pl-PL → pl); English if none.
function detectLocale(): Locale {
  const preferred = navigator.languages?.length ? navigator.languages : [navigator.language]
  for (const tag of preferred) {
    const primary = tag?.toLowerCase().split("-")[0]
    if (isLocale(primary)) return primary
  }
  return "en"
}

interface I18nContextType {
  locale: Locale
  /** The visitor's own choice: remembered, and wins over the site's default. */
  setLocale: (locale: Locale) => void
  /** The site's default language, or undefined for none: followed until the visitor picks one. */
  setSiteDefault: (locale: Locale | undefined) => void
  t: (key: TranslationKeys, params?: Record<string, string | number>) => string
}

const I18nContext = createContext<I18nContextType | null>(null)

// The visitor's own choice is kept in a cookie so it survives reloads and
// is sent with server-rendered responses. Apart from it, the site's default
// is remembered as last seen, so a later change of the default reaches
// visitors who never chose (and the page starts in it rather than switching
// once /config answers).
const COOKIE_NAME = "keygate_lang"
const COOKIE_MAX_AGE = 60 * 60 * 24 * 365
const SITE_DEFAULT_KEY = "keygate_site_locale"
const LEGACY_STORAGE_KEY = "keygate_lang"

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined
  for (const part of document.cookie.split(";")) {
    const entry = part.trim()
    if (!entry.startsWith(`${name}=`)) continue
    try {
      return decodeURIComponent(entry.slice(name.length + 1))
    } catch {
      return undefined
    }
  }
  return undefined
}

function writeCookie(name: string, value: string, maxAge: number) {
  if (typeof document === "undefined") return
  const secure = typeof location !== "undefined" && location.protocol === "https:" ? "; Secure" : ""
  // biome-ignore lint/suspicious/noDocumentCookie: cookie must also be readable by the server, which the Cookie Store API does not cover everywhere.
  document.cookie = `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; SameSite=Lax${secure}`
}

// Before, keygate_locale held the visitor's choice and the site default
// alike, which cannot be told apart: it is dropped. The visitor's choice
// used to live in localStorage; move it into the cookie once.
if (typeof localStorage !== "undefined") {
  localStorage.removeItem("keygate_locale")
  const legacy = localStorage.getItem(LEGACY_STORAGE_KEY)
  if (legacy !== null) {
    if (readCookie(COOKIE_NAME) === undefined && isLocale(legacy)) {
      writeCookie(COOKIE_NAME, legacy, COOKIE_MAX_AGE)
    }
    localStorage.removeItem(LEGACY_STORAGE_KEY)
  }
}

function chosenLocale(): Locale | undefined {
  const saved = readCookie(COOKIE_NAME)
  return isLocale(saved) ? saved : undefined
}

function siteOrBrowserLocale(): Locale {
  const site = localStorage.getItem(SITE_DEFAULT_KEY)
  return isLocale(site) ? site : detectLocale()
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => chosenLocale() ?? siteOrBrowserLocale())

  const setLocale = useCallback((l: Locale) => {
    setLocaleState(l)
    writeCookie(COOKIE_NAME, l, COOKIE_MAX_AGE)
  }, [])

  const setSiteDefault = useCallback((l: Locale | undefined) => {
    if (l) localStorage.setItem(SITE_DEFAULT_KEY, l)
    else localStorage.removeItem(SITE_DEFAULT_KEY)
    if (!chosenLocale()) setLocaleState(siteOrBrowserLocale())
  }, [])

  useEffect(() => {
    document.documentElement.lang = locale
  }, [locale])

  const t = useCallback(
    (key: TranslationKeys, params?: Record<string, string | number>): string => {
      let text: string = languages[locale].messages[key] || en[key] || key
      if (params) {
        for (const [k, v] of Object.entries(params)) {
          text = text.replaceAll(`{${k}}`, String(v))
        }
      }
      return text
    },
    [locale],
  )

  return <I18nContext.Provider value={{ locale, setLocale, setSiteDefault, t }}>{children}</I18nContext.Provider>
}

// A component that only needs a label — the toast's close button —
// must not be able to take the whole tree down by sitting outside the
// provider. useI18n still throws, because a page rendering text in the
// wrong place is a bug worth seeing; this one falls back to English.
// A crash in a provider is uncatchable by the ErrorBoundary below it,
// and leaves a page that looks fine and answers no clicks.
const fallbackI18n: I18nContextType = {
  locale: "en",
  setLocale: () => {},
  setSiteDefault: () => {},
  t: (key, params) => {
    let text: string = en[key] || key
    if (params) for (const [k, v] of Object.entries(params)) text = text.replaceAll(`{${k}}`, String(v))
    return text
  },
}

export function useI18nOptional() {
  return useContext(I18nContext) ?? fallbackI18n
}

export function useI18n() {
  const ctx = useContext(I18nContext)
  if (!ctx) throw new Error("useI18n must be used within I18nProvider")
  return ctx
}

export type { Locale, TranslationKeys }
