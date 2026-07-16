package raiffeisen

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

const (
	bankHost  = "rol.raiffeisenbank.rs"
	bankBase  = "https://" + bankHost
	userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0"
	origin    = bankBase
	referer   = bankBase + "/Retail/Home/Login"

	signalRBaseURL  = bankBase + "/Retail/signalr"
	signalRProtocol = "2.1"
	ibankingHubData = `[{"name":"ibankinghub"}]`

	requestTimeout = 45 * time.Second
)

type Client interface {
	Login() error
	LoginFont(username, password string) (*LoginFontResponse, error)
	RequestLoginPush(ctx context.Context, ticket, username string) (*LoginPushResult, error)
	LoginUPPush(firstStepTicket, pushRequestContent string, sessionID int) error
	DashboardPreview() ([]*DashboardPreviewAccount, error)
	AllAccountBalance() ([]*AccountBalance, error)
	TransactionalAccountTurnover(productCoreID string, accountNumber string, filter *TransactionalAccountTurnoverFilter) (*TransactionalAccountTurnover, error)
	TransactionalAccountReservedFunds(accountNumber string) (ReservedTransactions, error)
}

type client struct {
	logger       *slog.Logger
	httpClient   *http.Client
	streamClient *http.Client
}

func NewClient() (Client, error) {
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return nil, err
	}

	transport := &hostLockedTransport{base: &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}}
	checkRedirect := func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return fmt.Errorf("too many redirects")
		}
		return validateBankURL(req.URL)
	}

	return &client{
		logger:       slog.Default(),
		httpClient:   &http.Client{Jar: jar, Transport: transport, Timeout: requestTimeout, CheckRedirect: checkRedirect},
		streamClient: &http.Client{Jar: jar, Transport: transport, CheckRedirect: checkRedirect},
	}, nil
}

type hostLockedTransport struct {
	base http.RoundTripper
}

func (t *hostLockedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := validateBankURL(req.URL); err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req)
}

func validateBankURL(u *url.URL) error {
	if u == nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), bankHost) {
		return fmt.Errorf("refusing request outside %s", bankHost)
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("refusing non-standard bank port")
	}
	return nil
}

func statusError(operation string, statusCode int) error {
	return fmt.Errorf("%s: bank returned HTTP %d", operation, statusCode)
}

func (c *client) Login() error {
	req, err := http.NewRequest(http.MethodGet, bankBase+"/Retail/Home/Login", nil)
	if err != nil {
		return fmt.Errorf("create login request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.logger.Error("Error while request login page to fill cookie!", "err", err)
		return err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		c.logger.Error("Error while reading response from login page!", "err", err)
		return err
	}

	return nil
}

func (c *client) LoginFont(username string, password string) (*LoginFontResponse, error) {
	usernameBytes := []byte(strings.ToLower(username))
	if len(usernameBytes) < 8 {
		usernameBytes = bytes.Join([][]byte{usernameBytes, bytes.Repeat([]byte{0}, 8-len(usernameBytes))}, nil)
	}
	defer clear(usernameBytes)

	passwordBytes := []byte(password)
	defer clear(passwordBytes)
	saltedPassword := argon2.Key(
		passwordBytes,
		usernameBytes,
		3,
		4096,
		1,
		32,
	)
	defer clear(saltedPassword)

	request := struct {
		Username  string `json:"username"`
		Password  string `json:"password"`
		SessionID int    `json:"sessionID"`
	}{
		Username:  username,
		Password:  hex.EncodeToString(saltedPassword),
		SessionID: 1,
	}

	buf := new(bytes.Buffer)
	_ = json.NewEncoder(buf).Encode(request)
	defer clear(buf.Bytes())

	req, err := http.NewRequest(
		http.MethodPost,
		bankBase+"/Retail/Protected/Services/RetailLoginService.svc/LoginFont",
		buf,
	)
	if err != nil {
		return nil, fmt.Errorf("create credential login request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.logger.Error("Error while trying to login!", "err", err)
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, statusError("credential login", resp.StatusCode)
	}

	var response LoginFontResponse
	if err := json.NewDecoder(bomRemover(resp.Body)).Decode(&response); err != nil {
		c.logger.Error("Cannot decode LoginFont response", "err", err)
		return nil, err
	}
	return &response, nil
}

type signalRNegotiate struct {
	ConnectionToken string `json:"ConnectionToken"`
	ConnectionId    string `json:"ConnectionId"`
	ProtocolVersion string `json:"ProtocolVersion"`
}

type signalREnvelope struct {
	C string             `json:"C,omitempty"`
	S int                `json:"S,omitempty"`
	M []signalRServerInv `json:"M,omitempty"`
	I string             `json:"I,omitempty"`
	R json.RawMessage    `json:"R,omitempty"`
	E string             `json:"E,omitempty"`
}

type signalRServerInv struct {
	H string            `json:"H"`
	M string            `json:"M"`
	A []json.RawMessage `json:"A"`
}

type signalRClientInv struct {
	H string `json:"H"`
	M string `json:"M"`
	A []any  `json:"A"`
	I int    `json:"I"`
}

func (c *client) RequestLoginPush(ctx context.Context, ticket, username string) (*LoginPushResult, error) {
	token, err := c.signalRNegotiate(ctx)
	if err != nil {
		return nil, fmt.Errorf("signalr negotiate: %w", err)
	}

	listenCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ready := make(chan struct{})
	messages := make(chan signalREnvelope, 32)
	streamErr := make(chan error, 1)

	go c.signalRListen(listenCtx, token, ready, messages, streamErr)

	select {
	case <-ready:
	case err := <-streamErr:
		return nil, fmt.Errorf("signalr connect: %w", err)
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if err := c.signalRStart(ctx, token); err != nil {
		return nil, fmt.Errorf("signalr start: %w", err)
	}

	if err := c.signalRSend(ctx, token, ticket, username); err != nil {
		return nil, fmt.Errorf("signalr send: %w", err)
	}

	for {
		select {
		case env := <-messages:
			if env.E != "" {
				return nil, fmt.Errorf("signalr hub error: %s", env.E)
			}
			for _, inv := range env.M {
				if !strings.EqualFold(inv.M, "LoginUPRequestApproved") {
					c.logger.Debug("signalr server invocation (ignored)",
						"hub", inv.H, "method", inv.M)
					continue
				}
				if len(inv.A) == 0 {
					return nil, fmt.Errorf("LoginUPRequestApproved with no args")
				}
				var result LoginPushResult
				if err := json.Unmarshal(inv.A[0], &result); err != nil {
					return nil, fmt.Errorf("decode LoginUPRequestApproved: %w", err)
				}
				if !strings.EqualFold(result.Status, "APPROVED") {
					return &result, fmt.Errorf("login push %s", result.Status)
				}
				return &result, nil
			}
		case err := <-streamErr:
			return nil, fmt.Errorf("signalr stream: %w", err)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *client) LoginUPPush(firstStepTicket, pushRequestContent string, sessionID int) error {
	request := struct {
		FirstStepTicket    string `json:"firstStepTicket"`
		PushRequestContent string `json:"pushRequestContent"`
		SessionID          int    `json:"sessionID"`
	}{
		FirstStepTicket:    firstStepTicket,
		PushRequestContent: pushRequestContent,
		SessionID:          sessionID,
	}

	buf := new(bytes.Buffer)
	_ = json.NewEncoder(buf).Encode(request)

	req, err := http.NewRequest(
		http.MethodPost,
		bankBase+"/Retail/Protected/Services/RetailLoginService.svc/LoginUPPush",
		buf,
	)
	if err != nil {
		return fmt.Errorf("create 2FA completion request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return statusError("complete 2FA login", resp.StatusCode)
	}

	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	return nil
}

func (c *client) signalRNegotiate(ctx context.Context) (string, error) {
	u := signalRBaseURL + "/negotiate?clientProtocol=" + signalRProtocol +
		"&connectionData=" + url.QueryEscape(ibankingHubData) +
		fmt.Sprintf("&_=%d", time.Now().UnixMilli())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", fmt.Errorf("create SignalR negotiate request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", referer)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", statusError("SignalR negotiate", resp.StatusCode)
	}

	var n signalRNegotiate
	if err := json.NewDecoder(resp.Body).Decode(&n); err != nil {
		return "", err
	}
	if n.ConnectionToken == "" {
		return "", fmt.Errorf("empty connection token")
	}
	return n.ConnectionToken, nil
}

func (c *client) signalRListen(
	ctx context.Context,
	token string,
	ready chan<- struct{},
	messages chan<- signalREnvelope,
	errCh chan<- error,
) {
	u := signalRBaseURL + "/connect?transport=serverSentEvents&clientProtocol=" + signalRProtocol +
		"&connectionToken=" + url.QueryEscape(token) +
		"&connectionData=" + url.QueryEscape(ibankingHubData) +
		fmt.Sprintf("&tid=%d", time.Now().UnixNano()%10)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		errCh <- fmt.Errorf("create SignalR stream request: %w", err)
		return
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", referer)

	resp, err := c.streamClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			errCh <- ctx.Err()
		} else {
			errCh <- fmt.Errorf("SignalR stream request failed")
		}
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errCh <- statusError("SignalR connect", resp.StatusCode)
		return
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var once sync.Once

	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		if payload == "initialized" {
			once.Do(func() { close(ready) })
			continue
		}

		var env signalREnvelope
		if err := json.Unmarshal([]byte(payload), &env); err != nil {
			c.logger.Warn("signalr: cannot parse message", "err", err)
			continue
		}
		if env.S == 1 {
			once.Do(func() { close(ready) })
		}
		select {
		case messages <- env:
		case <-ctx.Done():
			return
		}
	}
	if err := scanner.Err(); err != nil && ctx.Err() == nil {
		errCh <- err
		return
	}
	if ctx.Err() == nil {
		errCh <- fmt.Errorf("SignalR stream closed unexpectedly")
	}
}

func (c *client) signalRStart(ctx context.Context, token string) error {
	u := signalRBaseURL + "/start?transport=serverSentEvents&clientProtocol=" + signalRProtocol +
		"&connectionToken=" + url.QueryEscape(token) +
		"&connectionData=" + url.QueryEscape(ibankingHubData) +
		fmt.Sprintf("&_=%d", time.Now().UnixMilli())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("create SignalR start request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", referer)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("SignalR start request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusError("SignalR start", resp.StatusCode)
	}
	return nil
}

func (c *client) signalRSend(ctx context.Context, token, ticket, username string) error {
	data, _ := json.Marshal(signalRClientInv{
		H: "ibankinghub",
		M: "CreateLoginPushRequest",
		A: []any{ticket, username},
		I: 0,
	})

	form := url.Values{}
	form.Set("data", string(data))

	u := signalRBaseURL + "/send?transport=serverSentEvents&clientProtocol=" + signalRProtocol +
		"&connectionToken=" + url.QueryEscape(token) +
		"&connectionData=" + url.QueryEscape(ibankingHubData)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("create SignalR send request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", referer)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("SignalR send request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusError("SignalR send", resp.StatusCode)
	}

	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	return nil
}

func bomRemover(reader io.Reader) io.Reader {
	transformer := unicode.BOMOverride(encoding.Nop.NewDecoder())
	return transform.NewReader(reader, transformer)
}

func (c *client) DashboardPreview() ([]*DashboardPreviewAccount, error) {
	request := struct {
		GridName string `json:"gridName"`
	}{
		GridName: "RetailUserDashboardPreview",
	}

	buf := new(bytes.Buffer)
	_ = json.NewEncoder(buf).Encode(request)

	req, err := http.NewRequest(
		http.MethodPost,
		bankBase+"/Retail/Protected/Services/DataService.svc/GetDashboardsPreview",
		buf,
	)
	if err != nil {
		return nil, fmt.Errorf("create dashboard request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.logger.Error("Error while trying to get dashboard preview!", "err", err)
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, statusError("dashboard", resp.StatusCode)
	}
	return decodeDashboardPreview(resp.Body)
}

func (c *client) AllAccountBalance() ([]*AccountBalance, error) {
	request := struct {
		GridName string `json:"gridName"`
	}{
		GridName: "RetailAccountBalancePreviewFlat-L",
	}

	buf := new(bytes.Buffer)
	_ = json.NewEncoder(buf).Encode(request)

	req, err := http.NewRequest(
		http.MethodPost,
		bankBase+"/Retail/Protected/Services/DataService.svc/GetAllAccountBalance",
		buf,
	)
	if err != nil {
		return nil, fmt.Errorf("create account balance request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, statusError("account balances", resp.StatusCode)
	}
	return decodeAccountBalances(resp.Body)
}

func (c *client) TransactionalAccountTurnover(productCoreID string, accountNumber string, filter *TransactionalAccountTurnoverFilter) (*TransactionalAccountTurnover, error) {
	gridName := "RetailAccountTurnoverTransactionPreviewMasterDetail-S"
	// You can try this, but it lacks card number and cannot be used for foreign currency accounts
	// gridName := "RetailAccountTurnoverTransactionDomesticPreviewMasterDetail-S"

	request := &TransactionalAccountTurnoverRequest{
		AccountNumber: accountNumber,
		FilterParam:   filter,
		GridName:      gridName,
		ProductCoreID: productCoreID,
	}

	buf := new(bytes.Buffer)
	_ = json.NewEncoder(buf).Encode(request)

	req, err := http.NewRequest(
		http.MethodPost,
		bankBase+"/Retail/Protected/Services/DataService.svc/GetTransactionalAccountTurnover",
		buf,
	)
	if err != nil {
		return nil, fmt.Errorf("create turnover request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.logger.Error("Error while getting transactional account turnover!", "err", err)
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, statusError("account turnover", resp.StatusCode)
	}
	return decodeTurnover(resp.Body)
}

func (c *client) TransactionalAccountReservedFunds(accountNumber string) (ReservedTransactions, error) {
	gridName := "RetailAccountReservedFundsPreviewFlat"

	request := &TransactionalAccountReservedFundsRequest{
		AccountNumber: accountNumber,
		GridName:      gridName,
	}

	buf := new(bytes.Buffer)
	_ = json.NewEncoder(buf).Encode(request)

	req, err := http.NewRequest(
		http.MethodPost,
		bankBase+"/Retail/Protected/Services/DataService.svc/GetTransactionalAccountReservedFunds",
		buf,
	)
	if err != nil {
		return nil, fmt.Errorf("create reserved funds request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.logger.Error("Error while getting transactional account reserved funds!", "err", err)
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, statusError("reserved funds", resp.StatusCode)
	}
	return decodeReservedTransactions(resp.Body)
}
