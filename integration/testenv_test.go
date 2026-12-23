// Package integration_test holds end-to-end scenario tests that exercise
// the test-mode server through real HTTP. Test names map 1:1 to the
// scenario numbers in AuthProxy's integration test requirements doc; see
// issue #26 for the spec mapping.
package integration_test

import (
	"net/http/httptest"
	"testing"

	"github.com/RichardKnop/go-oauth2-server/config"
	"github.com/RichardKnop/go-oauth2-server/database"
	"github.com/RichardKnop/go-oauth2-server/health"
	"github.com/RichardKnop/go-oauth2-server/models"
	"github.com/RichardKnop/go-oauth2-server/oauth"
	"github.com/RichardKnop/go-oauth2-server/oidc"
	"github.com/RichardKnop/go-oauth2-server/session"
	"github.com/RichardKnop/go-oauth2-server/testmode"
	"github.com/RichardKnop/go-oauth2-server/util/migrations"
	"github.com/RichardKnop/go-oauth2-server/web"
	"github.com/gorilla/sessions"
	"github.com/jinzhu/gorm"
)

// testServer is the handle a scenario test gets from newTestServer.
// Boots an in-process --test-mode server backed by an in-memory SQLite
// database. The Recorder, Queue, and DB are exposed so scenarios can
// inspect / mutate state without going through HTTP when they need to.
type testServer struct {
	URL          string
	Recorder     *testmode.Recorder
	Queue        *testmode.ScriptQueue
	DB           *gorm.DB
	OauthService *oauth.Service
	TestService  *testmode.Service

	server *httptest.Server
}

// newTestServer brings up an in-process test-mode server using
// testmode.BuildTestApp — same middleware chain and route layout as the
// runserver --test-mode binary. Each call gets its own fresh in-memory
// database.
func newTestServer(t *testing.T) *testServer {
	t.Helper()
	return newConfiguredTestServer(t, nil)
}

func newOIDCTestServer(t *testing.T) *testServer {
	t.Helper()
	return newConfiguredTestServer(t, func(cnf *config.Config, issuer string) {
		cnf.OIDC = &config.OIDCConfig{Issuer: issuer, AllowInsecureHTTP: true}
	})
}

func newConfiguredTestServer(t *testing.T, configure func(*config.Config, string)) *testServer {
	t.Helper()

	// Reserve the actual listener before initializing the provider so the
	// configured issuer is the same URL clients use to reach the server.
	httpSrv := httptest.NewUnstartedServer(nil)
	t.Cleanup(httpSrv.Close)
	cnf := testmode.NewConfig(":memory:")
	if configure != nil {
		configure(cnf, "http://"+httpSrv.Listener.Addr().String())
	}
	provider, err := oidc.NewProvider(cnf)
	if err != nil {
		t.Fatalf("configure OIDC provider: %v", err)
	}

	db, err := database.NewDatabase(cnf)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	if err := migrations.Bootstrap(db); err != nil {
		t.Fatalf("bootstrap migrations: %v", err)
	}
	if err := models.MigrateAll(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := testmode.Seed(db); err != nil {
		t.Fatalf("seed: %v", err)
	}

	healthService := health.NewService(db)
	oauthService := oauth.NewService(cnf, db, provider)
	sessionService := session.NewService(cnf, sessions.NewCookieStore([]byte(cnf.Session.Secret)))
	webService := web.NewService(cnf, oauthService, sessionService)
	testService := testmode.NewService(cnf, db, oauthService)

	handler := testmode.BuildTestApp(healthService, oauthService, webService, testService, cnf.Telemetry)
	httpSrv.Config.Handler = handler
	httpSrv.Start()
	// Stop serving requests before the database cleanup runs.
	t.Cleanup(httpSrv.Close)

	ts := &testServer{
		URL:          httpSrv.URL,
		Recorder:     testService.Recorder(),
		Queue:        testService.Queue(),
		DB:           db,
		OauthService: oauthService,
		TestService:  testService,
		server:       httpSrv,
	}

	return ts
}
