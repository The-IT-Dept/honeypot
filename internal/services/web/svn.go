package web

import (
	"crypto/md5"  //nolint:gosec // Subversion's other name for a file
	"crypto/sha1" //nolint:gosec // and this is the first
	"encoding/hex"
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/sqlitefile"
	"github.com/the-it-dept/honeypot/internal/story"
)

// svnTables are the tables of a working copy as Subversion 1.8 and later make them, without their rows.
func svnTables() []sqlitefile.Table {
	at := func(name string, cols ...int) sqlitefile.Index { return sqlitefile.Index{Name: name, Cols: cols} }
	as := func(sql, name string, cols ...int) sqlitefile.Index {
		return sqlitefile.Index{Name: name, SQL: sql, Cols: cols}
	}
	return []sqlitefile.Table{
		{Name: "REPOSITORY", Key: 1, SQL: "CREATE TABLE REPOSITORY (   id INTEGER PRIMARY KEY AUTOINCREMENT,   root  TEXT UNIQUE NOT NULL,   uuid  TEXT NOT NULL   )",
			Indexes: []sqlitefile.Index{at("sqlite_autoindex_REPOSITORY_1", 1), as("CREATE INDEX I_UUID ON REPOSITORY (uuid)", "I_UUID", 2), as("CREATE INDEX I_ROOT ON REPOSITORY (root)", "I_ROOT", 1)}},
		{Name: "sqlite_sequence", SQL: "CREATE TABLE sqlite_sequence(name,seq)"},
		{Name: "WCROOT", Key: 1, SQL: "CREATE TABLE WCROOT (   id  INTEGER PRIMARY KEY AUTOINCREMENT,   local_abspath  TEXT UNIQUE   )",
			Indexes: []sqlitefile.Index{at("sqlite_autoindex_WCROOT_1", 1), as("CREATE UNIQUE INDEX I_LOCAL_ABSPATH ON WCROOT (local_abspath)", "I_LOCAL_ABSPATH", 1)}},
		{Name: "PRISTINE", SQL: "CREATE TABLE PRISTINE (   checksum  TEXT NOT NULL PRIMARY KEY,   compression  INTEGER,   size  INTEGER NOT NULL,   refcount  INTEGER NOT NULL,   md5_checksum  TEXT NOT NULL   )",
			Indexes: []sqlitefile.Index{at("sqlite_autoindex_PRISTINE_1", 0), as("CREATE INDEX I_PRISTINE_MD5 ON PRISTINE (md5_checksum)", "I_PRISTINE_MD5", 4)}},
		{Name: "ACTUAL_NODE", SQL: "CREATE TABLE ACTUAL_NODE (   wc_id  INTEGER NOT NULL REFERENCES WCROOT (id),   local_relpath  TEXT NOT NULL,   parent_relpath  TEXT,   properties  BLOB,   conflict_old  TEXT,   conflict_new  TEXT,   conflict_working  TEXT,   prop_reject  TEXT,   changelist  TEXT,   text_mod  TEXT,   tree_conflict_data  TEXT,   conflict_data  BLOB,   older_checksum  TEXT REFERENCES PRISTINE (checksum),   left_checksum  TEXT REFERENCES PRISTINE (checksum),   right_checksum  TEXT REFERENCES PRISTINE (checksum),   PRIMARY KEY (wc_id, local_relpath)   )",
			Indexes: []sqlitefile.Index{at("sqlite_autoindex_ACTUAL_NODE_1", 0, 1), as("CREATE UNIQUE INDEX I_ACTUAL_PARENT ON ACTUAL_NODE (wc_id, parent_relpath,                                                     local_relpath)", "I_ACTUAL_PARENT", 0, 2, 1)}},
		{Name: "LOCK", SQL: "CREATE TABLE LOCK (   repos_id  INTEGER NOT NULL REFERENCES REPOSITORY (id),   repos_relpath  TEXT NOT NULL,   lock_token  TEXT NOT NULL,   lock_owner  TEXT,   lock_comment  TEXT,   lock_date  INTEGER,   PRIMARY KEY (repos_id, repos_relpath)   )",
			Indexes: []sqlitefile.Index{at("sqlite_autoindex_LOCK_1", 0, 1)}},
		{Name: "WORK_QUEUE", Key: 1, SQL: "CREATE TABLE WORK_QUEUE (   id  INTEGER PRIMARY KEY AUTOINCREMENT,   work  BLOB NOT NULL   )"},
		{Name: "WC_LOCK", SQL: "CREATE TABLE WC_LOCK (   wc_id  INTEGER NOT NULL  REFERENCES WCROOT (id),   local_dir_relpath  TEXT NOT NULL,   locked_levels  INTEGER NOT NULL DEFAULT -1,   PRIMARY KEY (wc_id, local_dir_relpath)  )",
			Indexes: []sqlitefile.Index{at("sqlite_autoindex_WC_LOCK_1", 0, 1)}},
		{Name: "NODES", SQL: "CREATE TABLE NODES (   wc_id  INTEGER NOT NULL REFERENCES WCROOT (id),   local_relpath  TEXT NOT NULL,   op_depth INTEGER NOT NULL,   parent_relpath  TEXT,   repos_id  INTEGER REFERENCES REPOSITORY (id),   repos_path  TEXT,   revision  INTEGER,   presence  TEXT NOT NULL,   moved_here  INTEGER,   moved_to  TEXT,   kind  TEXT NOT NULL,   properties  BLOB,   depth  TEXT,   checksum  TEXT REFERENCES PRISTINE (checksum),   symlink_target  TEXT,   changed_revision  INTEGER,   changed_date      INTEGER,   changed_author    TEXT,   translated_size  INTEGER,   last_mod_time  INTEGER,   dav_cache  BLOB,   file_external  INTEGER,   inherited_props  BLOB,   PRIMARY KEY (wc_id, local_relpath, op_depth)   )",
			Indexes: []sqlitefile.Index{at("sqlite_autoindex_NODES_1", 0, 1, 2), as("CREATE UNIQUE INDEX I_NODES_PARENT ON NODES (wc_id, parent_relpath,                                              local_relpath, op_depth)", "I_NODES_PARENT", 0, 3, 1, 2), as("CREATE UNIQUE INDEX I_NODES_MOVED ON NODES (wc_id, moved_to, op_depth)", "I_NODES_MOVED", 0, 9, 2)}},
		{Name: "EXTERNALS", SQL: "CREATE TABLE EXTERNALS (   wc_id  INTEGER NOT NULL REFERENCES WCROOT (id),   local_relpath  TEXT NOT NULL,   parent_relpath  TEXT NOT NULL,   repos_id  INTEGER NOT NULL REFERENCES REPOSITORY (id),   presence  TEXT NOT NULL,   kind  TEXT NOT NULL,   def_local_relpath         TEXT NOT NULL,   def_repos_relpath         TEXT NOT NULL,   def_operational_revision  TEXT,   def_revision              TEXT,   PRIMARY KEY (wc_id, local_relpath) )",
			Indexes: []sqlitefile.Index{at("sqlite_autoindex_EXTERNALS_1", 0, 1), as("CREATE UNIQUE INDEX I_EXTERNALS_DEFINED ON EXTERNALS (wc_id,                                                       def_local_relpath,                                                       local_relpath)", "I_EXTERNALS_DEFINED", 0, 6, 1)}},
	}
}

var svnMore = [][4]string{
	{"view", "NODES_CURRENT", "NODES_CURRENT", "CREATE VIEW NODES_CURRENT AS   SELECT * FROM nodes AS n     WHERE op_depth = (SELECT MAX(op_depth) FROM nodes AS n2                       WHERE n2.wc_id = n.wc_id                         AND n2.local_relpath = n.local_relpath)"},
	{"view", "NODES_BASE", "NODES_BASE", "CREATE VIEW NODES_BASE AS   SELECT * FROM nodes   WHERE op_depth = 0"},
	{"trigger", "nodes_insert_trigger", "NODES", "CREATE TRIGGER nodes_insert_trigger AFTER INSERT ON nodes WHEN NEW.checksum IS NOT NULL BEGIN   UPDATE pristine SET refcount = refcount + 1   WHERE checksum = NEW.checksum; END"},
	{"trigger", "nodes_delete_trigger", "NODES", "CREATE TRIGGER nodes_delete_trigger AFTER DELETE ON nodes WHEN OLD.checksum IS NOT NULL BEGIN   UPDATE pristine SET refcount = refcount - 1   WHERE checksum = OLD.checksum; END"},
	{"trigger", "nodes_update_checksum_trigger", "NODES", "CREATE TRIGGER nodes_update_checksum_trigger AFTER UPDATE OF checksum ON nodes WHEN NEW.checksum IS NOT OLD.checksum BEGIN   UPDATE pristine SET refcount = refcount + 1   WHERE checksum = NEW.checksum;   UPDATE pristine SET refcount = refcount - 1   WHERE checksum = OLD.checksum; END"},
}

// workingCopy is the .svn of a site that was checked out from Subversion, by path: the list of its files, and each of
// them as it was when it came.
func (s *site) workingCopy(files map[string]string, at time.Time) map[string][]byte {
	m := s.m
	out := map[string][]byte{"entries": []byte("12\n"), "format": []byte("12\n")}
	trunk := path.Base(m.Story.Name(story.Repository, "web")) + "/trunk"
	revision := 40 + m.Seed.Int("web/svn/revision", 3000)
	when := func(back time.Duration) int { return int(at.Add(-back).UnixMicro()) }
	author := func(p string) string { return m.Pick("web/svn/"+p, s.k.person, s.k.admin, s.k.person) }
	tables := svnTables()
	var nodes, pristine [][]any
	dirs := map[string]bool{"": true}
	seen := map[string]int{}
	for _, p := range sorted(files) {
		body := []byte(files[p])
		one, two := sha1.Sum(body), md5.Sum(body) //nolint:gosec // as above
		sum := hex.EncodeToString(one[:])
		out["pristine/"+sum[:2]+"/"+sum+".svn-base"] = body
		if i, ok := seen[sum]; ok {
			pristine[i][3] = pristine[i][3].(int) + 1 //nolint:forcetypeassert // put there below
		} else {
			seen[sum] = len(pristine)
			pristine = append(pristine, []any{"$sha1$" + sum, nil, len(body), 1, "$md5 $" + hex.EncodeToString(two[:])})
		}
		dir := strings.TrimSuffix(strings.TrimSuffix(p, path.Base(p)), "/")
		for d := dir; d != ""; d = strings.TrimSuffix(strings.TrimSuffix(d, path.Base(d)), "/") {
			dirs[d] = true
		}
		last := m.Seed.Int("web/svn/last/"+p, 30)
		nodes = append(nodes, []any{1, p, 0, dir, 1, trunk + "/" + p, revision, "normal", nil, nil, "file", nil, nil, "$sha1$" + sum, nil, revision - last, when(time.Duration(1+last*19) * time.Hour), author(p), len(body), when(0), nil, nil, nil})
	}
	for _, d := range sorted(dirs) {
		var parent, props any
		at := trunk
		if d != "" {
			parent, at = strings.TrimSuffix(strings.TrimSuffix(d, path.Base(d)), "/"), trunk+"/"+d
		} else {
			props = []byte("()")
		}
		nodes = append(nodes, []any{1, d, 0, parent, 1, at, revision, "normal", nil, nil, "dir", props, "infinity", nil, nil, revision, when(time.Hour), author(d), nil, nil, nil, nil, nil})
	}
	for i := range tables {
		switch t := &tables[i]; t.Name {
		case "REPOSITORY":
			t.Rows = [][]any{{1, "https://svn." + m.Domain + "/repos", m.Seed.UUID("web/svn")}}
		case "sqlite_sequence":
			t.Rows = [][]any{{"REPOSITORY", 1}, {"WCROOT", 1}}
		case "WCROOT":
			t.Rows = [][]any{{1, nil}}
		case "PRISTINE":
			t.Rows = pristine
		case "NODES":
			t.Rows = nodes
		}
	}
	b, err := sqlitefile.File(31, tables, svnMore...)
	if err != nil {
		return nil
	}
	out["wc.db"] = b
	return out
}
