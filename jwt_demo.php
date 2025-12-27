<?php
require_once 'vendor/autoload.php';

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

/**
 * JWT实际应用示例 - 包含登录验证和API保护
 */
class JWTAuthentication {
    
    private static $secretKey = 'MyVeryComplexSecretKeyForJWTTokenGeneration_2025!@#$%^&*()_+{}|:<>?[]\\;\'",./';
    private static $algorithm = 'HS256';
    
    // 模拟用户数据库
    private static $users = [
        'admin' => [
            'id' => 1,
            'username' => 'admin',
            'password' => '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', // admin123
            'roles' => ['admin', 'user'],
            'permissions' => ['read', 'write', 'delete', 'admin']
        ],
        'student' => [
            'id' => 2,
            'username' => 'student',
            'password' => '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', // student123
            'roles' => ['user'],
            'permissions' => ['read', 'write']
        ],
        'teacher' => [
            'id' => 3,
            'username' => 'teacher',
            'password' => '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', // teacher123
            'roles' => ['teacher', 'user'],
            'permissions' => ['read', 'write', 'teaching']
        ]
    ];
    
    /**
     * 用户登录验证
     */
    public static function login($username, $password) {
        // 验证用户名和密码
        if (!isset(self::$users[$username])) {
            return ['success' => false, 'error' => '用户不存在'];
        }
        
        $user = self::$users[$username];
        
        if (!password_verify($password, $user['password'])) {
            return ['success' => false, 'error' => '密码错误'];
        }
        
        // 生成JWT令牌
        $tokenPayload = [
            'sub' => (string)$user['id'],
            'username' => $username,
            'roles' => $user['roles'],
            'permissions' => $user['permissions'],
            'iat' => time(),
            'nbf' => time(),
            'exp' => time() + (24 * 60 * 60), // 24小时
            'jti' => bin2hex(random_bytes(16)),
            'session_id' => bin2hex(random_bytes(32)),
            'client_info' => [
                'ip' => self::getClientIP(),
                'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown',
                'login_time' => date('Y-m-d H:i:s')
            ]
        ];
        
        try {
            $token = JWT::encode($tokenPayload, self::$secretKey, self::$algorithm);
            
            return [
                'success' => true,
                'token' => $token,
                'refresh_token' => self::generateRefreshToken($user['id']),
                'expires_in' => 24 * 60 * 60,
                'user' => [
                    'id' => $user['id'],
                    'username' => $username,
                    'roles' => $user['roles'],
                    'permissions' => $user['permissions']
                ]
            ];
        } catch (Exception $e) {
            return ['success' => false, 'error' => '令牌生成失败'];
        }
    }
    
    /**
     * 验证和解析JWT令牌
     */
    public static function verifyToken($token) {
        try {
            $decoded = JWT::decode($token, new Key(self::$secretKey, self::$algorithm));
            return [
                'success' => true,
                'user' => json_decode(json_encode($decoded), true)
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => $e->getMessage()
            ];
        }
    }
    
    /**
     * 保护API端点
     */
    public static function protectAPI($token, $requiredPermission = null) {
        $verification = self::verifyToken($token);
        
        if (!$verification['success']) {
            return [
                'authorized' => false,
                'error' => '令牌无效或已过期',
                'code' => 401
            ];
        }
        
        $user = $verification['user'];
        
        // 检查权限
        if ($requiredPermission && !in_array($requiredPermission, $user['permissions'])) {
            return [
                'authorized' => false,
                'error' => '权限不足',
                'code' => 403
            ];
        }
        
        // 检查是否过期
        if (isset($user['exp']) && time() > $user['exp']) {
            return [
                'authorized' => false,
                'error' => '令牌已过期',
                'code' => 401
            ];
        }
        
        return [
            'authorized' => true,
            'user' => $user
        ];
    }
    
    /**
     * 生成刷新令牌
     */
    private static function generateRefreshToken($userId) {
        $payload = [
            'sub' => (string)$userId,
            'type' => 'refresh',
            'iat' => time(),
            'exp' => time() + (30 * 24 * 60 * 60), // 30天
            'jti' => bin2hex(random_bytes(16))
        ];
        
        return JWT::encode($payload, self::$secretKey, self::$algorithm);
    }
    
    /**
     * 获取客户端IP
     */
    private static function getClientIP() {
        $ipKeys = ['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_FORWARDED_FOR', 'HTTP_FORWARDED', 'REMOTE_ADDR'];
        
        foreach ($ipKeys as $key) {
            if (array_key_exists($key, $_SERVER) === true) {
                foreach (explode(',', $_SERVER[$key]) as $ip) {
                    $ip = trim($ip);
                    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) {
                        return $ip;
                    }
                }
            }
        }
        
        return $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    }
    
    /**
     * 生成单次使用令牌（用于密码重置、邮箱验证等）
     */
    public static function generateOneTimeToken($userId, $purpose) {
        $payload = [
            'sub' => (string)$userId,
            'purpose' => $purpose,
            'iat' => time(),
            'exp' => time() + (60 * 60), // 1小时
            'jti' => bin2hex(random_bytes(16)),
            'nonce' => bin2hex(random_bytes(32)) // 随机数，确保唯一性
        ];
        
        return JWT::encode($payload, self::$secretKey, self::$algorithm);
    }
}

// 模拟API端点
function simulateAPICall($endpoint, $token, $method = 'GET', $data = null) {
    echo "\n=== 模拟API调用: $method $endpoint ===\n";
    
    // 根据API端点确定所需权限
    $requiredPermission = null;
    if ($endpoint == '/admin/users' || $endpoint == '/admin/logs') {
        $requiredPermission = 'admin';
    } elseif ($endpoint == '/api/tasks') {
        $requiredPermission = 'write';
    } elseif ($endpoint == '/api/tasks/read') {
        $requiredPermission = 'read';
    }
    
    $protection = JWTAuthentication::protectAPI($token, $requiredPermission);
    
    if (!$protection['authorized']) {
        echo "❌ API调用被拒绝: " . $protection['error'] . "\n";
        echo "HTTP状态码: " . $protection['code'] . "\n";
        return false;
    }
    
    echo "✅ API调用成功\n";
    echo "用户ID: " . $protection['user']['sub'] . "\n";
    echo "用户名: " . $protection['user']['username'] . "\n";
    echo "权限: " . implode(', ', $protection['user']['permissions']) . "\n";
    echo "会话ID: " . $protection['user']['session_id'] . "\n";
    return true;
}

// 演示JWT在实际应用中的使用
echo "=== JWT 实际应用演示 ===\n\n";

// 1. 用户登录
echo "1. 用户登录验证:\n";
echo "-----------------------------------\n";

// 登录管理员
echo "管理员登录 (admin/admin123):\n";
$adminLogin = JWTAuthentication::login('admin', 'admin123');
if ($adminLogin['success']) {
    echo "✅ 登录成功!\n";
    echo "Token: " . substr($adminLogin['token'], 0, 80) . "...\n";
    echo "刷新Token: " . substr($adminLogin['refresh_token'], 0, 50) . "...\n\n";
} else {
    echo "❌ 登录失败: " . $adminLogin['error'] . "\n\n";
}

// 登录学生
echo "学生登录 (student/student123):\n";
$studentLogin = JWTAuthentication::login('student', 'student123');
if ($studentLogin['success']) {
    echo "✅ 登录成功!\n";
    echo "Token: " . substr($studentLogin['token'], 0, 80) . "...\n";
    echo "刷新Token: " . substr($studentLogin['refresh_token'], 0, 50) . "...\n\n";
} else {
    echo "❌ 登录失败: " . $studentLogin['error'] . "\n\n";
}

// 2. API访问测试
echo "2. API访问权限测试:\n";
echo "-----------------------------------\n";

// 使用管理员令牌访问受保护的API
echo "管理员访问用户管理API:\n";
simulateAPICall('/admin/users', $adminLogin['token']);

echo "\n学生尝试访问管理API:\n";
simulateAPICall('/admin/users', $studentLogin['token']);

echo "\n学生访问任务API:\n";
simulateAPICall('/api/tasks', $studentLogin['token']);

echo "\n学生访问只读任务API:\n";
simulateAPICall('/api/tasks/read', $studentLogin['token']);

// 3. 生成一次性令牌
echo "\n3. 生成一次性令牌:\n";
echo "-----------------------------------\n";
$passwordResetToken = JWTAuthentication::generateOneTimeToken(2, 'password_reset');
echo "密码重置令牌: " . substr($passwordResetToken, 0, 80) . "...\n";

$emailVerifyToken = JWTAuthentication::generateOneTimeToken(3, 'email_verify');
echo "邮箱验证令牌: " . substr($emailVerifyToken, 0, 80) . "...\n";

// 4. 令牌解析演示
echo "\n4. 令牌内容解析:\n";
echo "-----------------------------------\n";
$parsed = JWTAuthentication::verifyToken($adminLogin['token']);
if ($parsed['success']) {
    echo "✅ 令牌解析成功\n";
    echo "令牌载荷内容:\n";
    foreach ($parsed['user'] as $key => $value) {
        if (is_array($value)) {
            echo "  $key: " . json_encode($value, JSON_UNESCAPED_UNICODE) . "\n";
        } else {
            echo "  $key: $value\n";
        }
    }
}

echo "\n=== 演示完成 ===\n";
echo "✅ JWT安全码生成完成！\n";
echo "💡 提示: 在生产环境中，请使用环境变量存储密钥，并实施额外的安全措施。\n";
?>