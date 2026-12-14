$(document).ready(function () {
    const isProfilePage = window.location.pathname.startsWith('/user/profile');

    function showFeedback(message, type) {
        const box = $('#feedback, #authAlert');
        box.removeClass('d-none alert-success alert-danger alert-info')
           .addClass('alert-' + type)
           .text(message);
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
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            success: function (data) {
                $('#profile').text(data.fullName || 'Authenticated User');
                $('#userEmail').text(data.email || '');
                if (data.images) {
                    $('#images').attr('src', data.images);
                }
                loadTokenTable();
            },
            error: function (xhr) {
                showFeedback('Session invalid or revoked (' + xhr.status + '). Please login again.', 'danger');
                setTimeout(function () {
                    localStorage.clear();
                    window.location.href = '/login';
                }, 1200);
            }
        });
    }

    function loadTokenTable() {
        $.ajax({
            type: 'GET',
            url: '/auth/tokens',
            dataType: 'json',
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            success: function (data) {
                let html = '<h6>Access Tokens (Nimbus JWT)</h6><table class="table table-sm table-bordered mb-4">' +
                    '<thead><tr><th>ID</th><th>JTI</th><th>Preview</th><th>Status</th><th>Expires At</th></tr></thead><tbody>';
                (data.accessTokens || []).forEach(function (t) {
                    const status = t.revoked ? 'REVOKED' : (t.expired ? 'EXPIRED' : 'ACTIVE');
                    html += '<tr><td>' + t.id + '</td><td><code>' + (t.jti || '') + '</code></td><td><code>' +
                        (t.tokenPreview || '') + '</code></td><td>' + status + '</td><td>' + (t.expiresAt || '') + '</td></tr>';
                });
                html += '</tbody></table>';

                html += '<h6>Refresh Tokens (Database)</h6><table class="table table-sm table-bordered">' +
                    '<thead><tr><th>ID</th><th>Preview</th><th>Status</th><th>Expires At</th><th>Replaced By</th></tr></thead><tbody>';
                (data.refreshTokens || []).forEach(function (r) {
                    const status = r.revoked ? 'REVOKED' : (r.expired ? 'EXPIRED' : 'ACTIVE');
                    html += '<tr><td>' + r.id + '</td><td><code>' + (r.tokenPreview || '') + '</code></td><td>' +
                        status + '</td><td>' + (r.expiryDate || '') + '</td><td><code>' + (r.replacedByPreview || '-') + '</code></td></tr>';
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
        const email = $('#email').val();
        const password = $('#password').val();
        const basicInfo = JSON.stringify({
            email: email,
            password: password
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
            showFeedback('No refresh token available in localStorage.', 'danger');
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
                showFeedback('Refresh token thành công! Access token và refresh token mới đã được cập nhật.', 'success');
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

    $('#Logout, #logout').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/logout',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: localStorage.refreshToken || null }),
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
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
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });
});
