export interface Env {
  DB: D1Database
  JWT_SECRET: string
  ADMIN_WHATSAPP: string  // ex: 5585991507807
}

export interface User {
  id: string
  name: string
  email: string
  password_hash: string
  is_admin: number
  reset_token: string | null
  reset_token_expires: string | null
  created_at: string
}
