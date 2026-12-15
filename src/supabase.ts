import { createClient } from "@supabase/supabase-js";
import dotenv from "dotenv";

dotenv.config();

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseServiceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!supabaseUrl) {
    throw new Error("ไม่พบ SUPABASE_URL ใน .env");
}

if (!supabaseServiceRoleKey) {
    throw new Error("ไม่พบ SUPABASE_SERVICE_ROLE_KEY ใน .env");
}

export const supabase = createClient(
    supabaseUrl,
    supabaseServiceRoleKey
);

export const STORAGE_BUCKET = "files";