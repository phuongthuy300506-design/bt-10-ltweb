$(document).ready(function () {
    const isProfilePage = window.location.pathname.startsWith('/user/profile');

    function showFeedback(message, type) {
        const box = $('#feedback, #authAlert');
        box.removeClass('d-none alert-success alert-danger alert-info alert-warning')
            .addClass('alert-' + type)
            .text(message);
    }

    function escapeHtml(text) {
        if (text === null || text === undefined) return '';
        return String(text)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function authHeader(xhr) {
        if (localStorage.token) {
            xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
        }
    }

    function loadUserProfile() {
        if (!localStorage.token) {
            window.location.href = '/login';
            return;
        }

        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            beforeSend: authHeader,
            success: function (data) {
                $('#profile').text(data.fullName || 'Authenticated User');
                $('#userEmail').text(data.email || '');
                $('#userRole').text('ROLE_' + (data.role || 'USER'));
                if (data.images) {
                    $('#images').attr('src', data.images);
                }
                inspectJwt();
                loadTokenTable();
            },
            error: function (xhr) {
                showFeedback('Phiên đăng nhập không hợp lệ hoặc đã bị thu hồi (' + xhr.status + '). Đang quay về trang đăng nhập...', 'danger');
                setTimeout(function () {
                    localStorage.clear();
                    window.location.href = '/login';
                }, 1400);
            }
        });
    }

    function inspectJwt() {
        $.ajax({
            type: 'GET',
            url: '/auth/inspect',
            dataType: 'json',
            beforeSend: authHeader,
            success: function (data) {
                $('#jwtHeader').text(JSON.stringify(data.header || {}, null, 2));
                $('#jwtPayload').text(JSON.stringify(data.payload || {}, null, 2));
            }
        });
    }

    function renderStatusBadge(revoked, expired) {
        if (revoked) return '<span class="badge bg-danger">REVOKED</span>';
        if (expired) return '<span class="badge bg-secondary">EXPIRED</span>';
        return '<span class="badge bg-success">ACTIVE</span>';
    }

    function loadTokenTable() {
        $.ajax({
            type: 'GET',
            url: '/auth/tokens',
            dataType: 'json',
            beforeSend: authHeader,
            success: function (data) {
                let html = '<h6>Access Tokens (Nimbus SignedJWT)</h6>' +
                    '<table class="table table-sm table-bordered align-middle mb-4">' +
                    '<thead><tr><th>ID</th><th>Key ID</th><th>JTI</th><th>Family</th><th>Preview</th><th>Status</th><th>Reason</th><th>Expires At</th><th>Action</th></tr></thead><tbody>';

                (data.accessTokens || []).forEach(function (t) {
                    const actionBtn = (!t.revoked && !t.expired)
                        ? '<button class="btn btn-xs btn-outline-danger btn-sm py-0 revoke-access-btn" data-id="' + t.id + '">Revoke</button>'
                        : '-';
                    html += '<tr>' +
                        '<td>' + t.id + '</td>' +
                        '<td><code>' + escapeHtml(t.keyId || '-') + '</code></td>' +
                        '<td><code>' + escapeHtml(t.jti || '') + '</code></td>' +
                        '<td><code>' + escapeHtml((t.tokenFamily || '').substring(0, 8)) + '</code></td>' +
                        '<td><code>' + escapeHtml(t.tokenPreview || '') + '</code></td>' +
                        '<td>' + renderStatusBadge(t.revoked, t.expired) + '</td>' +
                        '<td>' + escapeHtml(t.revokedReason || '-') + '</td>' +
                        '<td>' + escapeHtml(t.expiresAt || '') + '</td>' +
                        '<td>' + actionBtn + '</td>' +
                        '</tr>';
                });
                html += '</tbody></table>';

                html += '<h6>Refresh Tokens (Database)</h6>' +
                    '<table class="table table-sm table-bordered align-middle">' +
                    '<thead><tr><th>ID</th><th>Family</th><th>Preview</th><th>Status</th><th>Reason</th><th>Replaced By</th><th>Expires At</th><th>Action</th></tr></thead><tbody>';

                (data.refreshTokens || []).forEach(function (r) {
                    const actionBtn = (!r.revoked && !r.expired)
                        ? '<button class="btn btn-xs btn-outline-danger btn-sm py-0 revoke-refresh-btn" data-id="' + r.id + '">Revoke</button>'
                        : '-';
                    html += '<tr>' +
                        '<td>' + r.id + '</td>' +
                        '<td><code>' + escapeHtml((r.tokenFamily || '').substring(0, 8)) + '</code></td>' +
                        '<td><code>' + escapeHtml(r.tokenPreview || '') + '</code></td>' +
                        '<td>' + renderStatusBadge(r.revoked, r.expired) + '</td>' +
                        '<td>' + escapeHtml(r.revokedReason || '-') + '</td>' +
                        '<td><code>' + escapeHtml(r.replacedByPreview || '-') + '</code></td>' +
                        '<td>' + escapeHtml(r.expiryDate || '') + '</td>' +
                        '<td>' + actionBtn + '</td>' +
                        '</tr>';
                });
                html += '</tbody></table>';
                $('#tokenTables').html(html);
            }
        });
    }

    if (isProfilePage) {
        loadUserProfile();
    }

    $('#Login').click(function () {
        const basicInfo = JSON.stringify({
            email: $('#email').val(),
            password: $('#password').val()
        });

        $.ajax({
            type: 'POST',
            url: '/auth/login',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: basicInfo,
            success: function (data) {
                localStorage.token = data.token;
                if (data.refreshToken) {
                    localStorage.refreshToken = data.refreshToken;
                }
                window.location.href = '/user/profile';
            },
            error: function (xhr) {
                const msg = xhr.responseJSON && xhr.responseJSON.description
                    ? xhr.responseJSON.description
                    : 'Login Failed';
                showFeedback(msg, 'danger');
            }
        });
    });

    $('#RegisterBtn').click(function () {
        const payload = JSON.stringify({
            fullName: $('#regFullName').val(),
            email: $('#regEmail').val(),
            password: $('#regPassword').val()
        });

        $.ajax({
            type: 'POST',
            url: '/auth/signup',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: payload,
            success: function (data) {
                $('#email').val(data.email);
                const loginTab = document.querySelector('#login-tab');
                if (loginTab && window.bootstrap) {
                    new bootstrap.Tab(loginTab).show();
                }
                showFeedback('Đăng ký thành công cho ' + data.email + '. Bạn có thể đăng nhập ngay!', 'success');
            },
            error: function (xhr) {
                const msg = xhr.responseJSON && xhr.responseJSON.detail
                    ? xhr.responseJSON.detail
                    : 'Signup Failed';
                showFeedback(msg, 'danger');
            }
        });
    });

    $('#RefreshToken').click(function () {
        if (!localStorage.refreshToken) {
            showFeedback('Không tìm thấy refreshToken trong localStorage.', 'danger');
            return;
        }
        $.ajax({
            type: 'POST',
            url: '/auth/refresh-token',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: localStorage.refreshToken }),
            success: function (data) {
                localStorage.token = data.token;
                localStorage.refreshToken = data.refreshToken;
                showFeedback('Refresh token thành công! Access token & refresh token mới đã được cấp (kid: ' + (data.keyId || '-') + ').', 'success');
                inspectJwt();
                loadTokenTable();
            },
            error: function (xhr) {
                const msg = xhr.responseJSON && xhr.responseJSON.detail
                    ? xhr.responseJSON.detail
                    : 'Refresh token failed';
                showFeedback(msg, 'danger');
            }
        });
    });

    $('#CheckMe').click(function () {
        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            beforeSend: authHeader,
            success: function (data) {
                showFeedback('Token hợp lệ! Đã xác thực user: ' + data.email, 'success');
            },
            error: function (xhr) {
                const msg = xhr.responseJSON && xhr.responseJSON.detail
                    ? xhr.responseJSON.detail
                    : 'HTTP ' + xhr.status;
                showFeedback('Token bị từ chối (' + xhr.status + '): ' + msg, 'danger');
            }
        });
    });

    $('#RotateKey').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/keys/rotate',
            dataType: 'json',
            beforeSend: authHeader,
            success: function (data) {
                showFeedback('Đã xoay khóa RSA JWK mới: ' + data.newKeyId + ' (JWKS hiện có ' + data.activeJwksCount + ' khóa công khai). Hãy bấm Refresh Token để ký token bằng khóa mới!', 'info');
            },
            error: function (xhr) {
                showFeedback('Rotate key failed (' + xhr.status + ')', 'danger');
            }
        });
    });

    $(document).on('click', '.revoke-access-btn', function () {
        const tokenId = $(this).data('id');
        $.ajax({
            type: 'POST',
            url: '/auth/revoke',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ tokenId: tokenId }),
            beforeSend: authHeader,
            success: function (res) {
                showFeedback('Đã thu hồi Access Token #' + tokenId + ' (revokedCount=' + res.revokedCount + '). Hãy thử bấm "Verify /users/me" hoặc "Refresh Token".', 'warning');
                loadTokenTable();
            },
            error: function (xhr) {
                showFeedback('Không thể thu hồi token (' + xhr.status + ').', 'danger');
            }
        });
    });

    $(document).on('click', '.revoke-refresh-btn', function () {
        const refreshTokenId = $(this).data('id');
        $.ajax({
            type: 'POST',
            url: '/auth/revoke',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshTokenId: refreshTokenId }),
            beforeSend: authHeader,
            success: function (res) {
                showFeedback('Đã thu hồi Refresh Token #' + refreshTokenId + ' (revokedCount=' + res.revokedCount + ').', 'warning');
                loadTokenTable();
            },
            error: function (xhr) {
                showFeedback('Không thể thu hồi refresh token (' + xhr.status + ').', 'danger');
            }
        });
    });

    $('#Logout, #logout').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/logout',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: localStorage.refreshToken || null }),
            beforeSend: authHeader,
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });

    $('#RevokeAll').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/revoke',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ revokeAll: true }),
            beforeSend: authHeader,
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });
});
