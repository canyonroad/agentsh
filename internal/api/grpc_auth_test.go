package api

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/approvals"
	"github.com/agentsh/agentsh/internal/auth"
	"github.com/agentsh/agentsh/internal/config"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

func newGRPCAuthTestApp(t *testing.T) *App {
	t.Helper()
	keysPath := filepath.Join(t.TempDir(), "keys.yaml")
	require.NoError(t, os.WriteFile(keysPath, []byte(`
- key: sk-agent
  role: agent
- key: sk-approver
  role: approver
- key: sk-admin
  role: admin
`), 0o600))
	keys, err := auth.LoadAPIKeys(keysPath, "X-API-Key")
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.Type = "api_key"
	return &App{cfg: cfg, apiKeyAuth: keys}
}

func TestGRPCUnaryAuthInterceptor_HTTPRoleParity(t *testing.T) {
	for _, tt := range []struct {
		name        string
		key         string
		authType    string
		disableAuth bool
		wantRole    string
		wantCode    codes.Code
	}{
		{name: "agent", key: "sk-agent", wantRole: "agent", wantCode: codes.PermissionDenied},
		{name: "approver", key: "sk-approver", wantRole: "approver", wantCode: codes.OK},
		{name: "admin", key: "sk-admin", wantRole: "admin", wantCode: codes.OK},
		{name: "missing key", wantCode: codes.Unauthenticated},
		{name: "invalid key", key: "invalid", wantCode: codes.Unauthenticated},
		{name: "auth none", authType: "none", wantCode: codes.PermissionDenied},
		{name: "development auth disabled", disableAuth: true, wantCode: codes.PermissionDenied},
	} {
		t.Run(tt.name, func(t *testing.T) {
			app := newGRPCAuthTestApp(t)
			if tt.authType != "" {
				app.cfg.Auth.Type = tt.authType
			}
			app.cfg.Development.DisableAuth = tt.disableAuth
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-api-key", tt.key))
			for _, method := range []string{
				grpcMethodListApprovals, grpcMethodResolveApproval,
				grpcMethodCreateSession, grpcMethodDestroySession, grpcMethodPatchSession, grpcMethodPolicyTest,
			} {
				t.Run(method, func(t *testing.T) {
					wantCode := tt.wantCode
					if method != grpcMethodListApprovals && method != grpcMethodResolveApproval && wantCode == codes.PermissionDenied {
						// HTTP leaves session management and policy testing ungated by role.
						wantCode = codes.OK
					}
					called := false
					_, err := GRPCUnaryAuthInterceptor(app)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, func(ctx context.Context, req any) (any, error) {
						called = true
						role, _ := ctx.Value(ctxKeyRole).(string)
						require.Equal(t, tt.wantRole, role)
						return nil, nil
					})
					require.Equal(t, wantCode, status.Code(err))
					require.Equal(t, wantCode == codes.OK, called)
				})
			}
		})
	}
}

func TestGRPCResolveApproval_AgentCannotSelfApprove(t *testing.T) {
	app := newGRPCAuthTestApp(t)
	app.approvals = approvals.New("api", time.Minute, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resolved := make(chan approvals.Resolution, 1)
	go func() {
		res, _ := app.approvals.RequestApproval(ctx, approvals.Request{ID: "pending", SessionID: "session"})
		resolved <- res
	}()
	require.Eventually(t, func() bool { return len(app.approvals.ListPending()) == 1 }, time.Second, time.Millisecond)
	request, err := structpb.NewStruct(map[string]any{"id": "pending", "decision": "approve"})
	require.NoError(t, err)
	server := &grpcServer{app: app}
	handler := func(ctx context.Context, req any) (any, error) {
		return server.ResolveApproval(ctx, req.(*structpb.Struct))
	}
	info := &grpc.UnaryServerInfo{FullMethod: grpcMethodResolveApproval}
	agentCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("x-api-key", "sk-agent"))
	_, err = GRPCUnaryAuthInterceptor(app)(agentCtx, request, info, handler)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Len(t, app.approvals.ListPending(), 1)
	approverCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("x-api-key", "sk-approver"))
	_, err = GRPCUnaryAuthInterceptor(app)(approverCtx, request, info, handler)
	require.NoError(t, err)
	select {
	case res := <-resolved:
		require.True(t, res.Approved)
	case <-time.After(time.Second):
		t.Fatal("approval did not resolve")
	}
}

func TestGRPCStreamAuthInterceptor_PropagatesRole(t *testing.T) {
	app := newGRPCAuthTestApp(t)
	for _, tt := range []struct {
		key      string
		wantCode codes.Code
	}{
		{key: "sk-agent", wantCode: codes.OK},
		{key: "invalid", wantCode: codes.Unauthenticated},
	} {
		t.Run(tt.key, func(t *testing.T) {
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-api-key", tt.key))
			stream := &captureServerStream{ctx: ctx}
			called := false
			err := GRPCStreamAuthInterceptor(app)(nil, stream, &grpc.StreamServerInfo{FullMethod: grpcMethodExecStream}, func(_ any, stream grpc.ServerStream) error {
				called = true
				require.Equal(t, "agent", stream.Context().Value(ctxKeyRole))
				return nil
			})
			require.Equal(t, tt.wantCode, status.Code(err))
			require.Equal(t, tt.wantCode == codes.OK, called)
		})
	}
}
