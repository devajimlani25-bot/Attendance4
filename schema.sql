-- Cloudflare D1 schema. Run: npx wrangler d1 execute attendance --remote --file=schema.sql
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('teacher','student')),
  name TEXT NOT NULL,
  username TEXT NOT NULL UNIQUE,
  pw TEXT NOT NULL,
  created TEXT NOT NULL DEFAULT (date('now'))
);
CREATE TABLE IF NOT EXISTS classes (
  id TEXT PRIMARY KEY,
  teacher_id TEXT NOT NULL,
  name TEXT NOT NULL,
  code TEXT NOT NULL UNIQUE,
  seat_rows INTEGER NOT NULL DEFAULT 4,
  seat_cols INTEGER NOT NULL DEFAULT 6
);
CREATE TABLE IF NOT EXISTS enrollments (
  class_id TEXT NOT NULL,
  student_id TEXT NOT NULL,
  seat TEXT,                       -- "row,col" (zero-based) or NULL when unseated
  PRIMARY KEY (class_id, student_id)
);
CREATE TABLE IF NOT EXISTS attendance (
  class_id TEXT NOT NULL,
  student_id TEXT NOT NULL,
  date TEXT NOT NULL,              -- YYYY-MM-DD
  status TEXT NOT NULL CHECK (status IN ('present','late','absent')),
  PRIMARY KEY (class_id, student_id, date)
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,           -- 'admin' for the admin login
  expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_classes_teacher ON classes(teacher_id);
CREATE INDEX IF NOT EXISTS idx_enroll_student ON enrollments(student_id);
