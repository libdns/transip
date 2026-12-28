package transip

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/libdns/libdns"
	"github.com/libdns/transip/client"
	"github.com/pbergman/http-client-utils"
	"github.com/pbergman/libdns-provider"
)

type Client interface {
	provider.Client
	provider.ZoneAwareClient
}

type Provider struct {
	// AuthLogin the login used for authentication
	AuthLogin string `json:"login"`
	// AuthReadOnly set to true to create readonly keys
	AuthReadOnly bool `json:"read_only"`
	// AuthNotGlobalKey can be set to true to generate keys that are
	// restricted to clients with IP addresses included in the whitelist.
	AuthNotGlobalKey bool `json:"not_global_key"`
	// AuthExpirationTime specifies the time-to-live for an authentication token.
	AuthExpirationTime client.ExpirationTime `json:"expiration_time"`

	// PrivateKey can be generated here:
	// https://www.transip.nl/cp/account/api
	//
	// It is used for authentication and can be provided either as a
	// string containing the key or as a filepath to a file containing
	// the private key.
	PrivateKey string `json:"private_key"`

	// DebugLevel sets the verbosity for logging API requests and responses.
	DebugLevel clientutils.OutputLevel `json:"debug_level"`
	// DebugOut defines the output destination for debug logs.
	// Defaults to standard output (STDOUT).
	DebugOut io.Writer `json:"-"`

	// BaseURI is the base URI used for API calls.
	// Default: https://api.transip.nl/v6/
	BaseUri *ApiBaseUri `json:"base_uri"`

	// TokenStorage specifies where tokens are stored and can be reused
	// until they expire. It can be set to:
	// - "memory" for in-memory storage,
	// - a file path for storing keys on disk
	// - empty, in which case keys will be stored in a "transip" directory
	//   in the user's temp folder.
	TokenStorage string `json:"token_storage"`
	tokenStorage client.Storage

	// UserAgent identifies this client so it is easily distinguishable
	// among connected agents.
	UserAgent string `json:"user_agent"`

	// MaxAttempts sets the maximum number of attempts, including the initial
	// request, before the client fails. Defaults to 4.
	// See HTTPRetryCodes for retryable status codes.
	MaxAttempts int `json:"max_attempts"`

	// RetryCodes specifies the HTTP status codes that trigger a retry.
	// Defaults to 401, 408, 429, 500,
	// See:https://api.transip.nl/rest/docs.html#header-rate-limit
	RetryCodes []int `json:"retry_codes"`

	// ClientControl has two modes:
	// - RecordLevelControl (default): updates records individually.
	// - FullZoneControl: replaces the entire zone in a single call.
	//   While this is much faster, it can encounter race conditions if
	//   another program modifies the zone simultaneously, as updates
	//   may be overwritten.
	ClientControl client.ControleMode `json:"client_control_mode"`
	client        Client

	lock sync.RWMutex
	once sync.Once
}

func (p *Provider) init() {
	p.PrivateKey = strings.TrimSpace(p.PrivateKey)

	if nil == p.BaseUri {
		p.BaseUri = DefaultApiBaseUri()
	}

	if nil == p.DebugOut {
		p.DebugOut = os.Stdout
	}

	if p.TokenStorage == "memory" && "" == p.AuthExpirationTime {
		p.AuthExpirationTime = client.ExpirationTime1Hour
	}

	if "" == p.AuthExpirationTime {
		p.AuthExpirationTime = client.ExpirationTime1Day
	}

	if p.tokenStorage == nil {
		p.tokenStorage = NewTokenStorage(p.TokenStorage)
	}

	if 0 == p.MaxAttempts {
		p.MaxAttempts = 4
	}

	if nil == p.RetryCodes {
		p.RetryCodes = []int{
			http.StatusRequestTimeout,
			http.StatusTooManyRequests,
			http.StatusInternalServerError,
		}
	}

	if "" == p.UserAgent {
		p.UserAgent = clientutils.DefaultUserAgent[Provider]()
	}

}

func (p *Provider) getClient() Client {

	p.once.Do(func() {
		p.init()
		p.client = client.NewClient(p, p.tokenStorage, p.ClientControl)
	})

	return p.client
}

func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	return provider.GetRecords(ctx, &p.lock, p.getClient(), zone)
}

func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return provider.AppendRecords(ctx, &p.lock, p.getClient(), zone, recs)
}

func (p *Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return provider.SetRecords(ctx, &p.lock, p.getClient(), zone, recs)
}

func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return provider.DeleteRecords(ctx, &p.lock, p.getClient(), zone, recs)
}

func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	return provider.ListZones(ctx, &p.lock, p.getClient())
}

func NewTokenStorage(location string) client.Storage {
	var storage client.Storage

	if location == "memory" {
		storage = client.NewTokenMemoryStorage()
	} else {

		if location == "" {
			location = filepath.Join(os.TempDir(), "transip")
		}

		var err error

		storage, err = client.NewTokenFileStorage(location)

		if err != nil {
			storage = client.NewTokenMemoryStorage()
		}
	}

	return storage
}

// Interface guards
var (
	_ client.Config         = (*Provider)(nil)
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
