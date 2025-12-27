<?php
require_once 'vendor/autoload.php';

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

/**
 * 生成复杂的JWT安全令牌
 */
class JWTGenerator {
    
    // 复杂的密钥（生产环境中应该从环境变量读取）
    private static $secretKey = 'MyVeryComplexSecretKeyForJWTTokenGeneration_2025!@#$%^&*()_+{}|:<>?[]\\;\'",./';
    
    // 算法
    private static $algorithm = 'HS256';
    
    /**
     * 生成JWT令牌
     */
    public static function generateToken($userId, $username, $additionalClaims = []) {
        $now = time();
        
        // 基础声明
        $payload = [
            // 签发者
            'iss' => 'https://your-app.com',
            // 接收者
            'aud' => 'https://your-app.com',
            // 主题
            'sub' => (string)$userId,
            // 用户名
            'username' => $username,
            // 签发时间
            'iat' => $now,
            // 生效时间
            'nbf' => $now,
            // 过期时间（24小时）
            'exp' => $now + (24 * 60 * 60),
            // JWT ID（唯一标识符）
            'jti' => bin2hex(random_bytes(16)),
            // 令牌版本（用于撤销旧令牌）
            'ver' => '1.0',
            // 客户端信息
            'client' => [
                'ip' => $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1',
                'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown',
                'device' => self::detectDevice()
            ],
            // 权限和角色
            'roles' => $additionalClaims['roles'] ?? ['user'],
            'permissions' => $additionalClaims['permissions'] ?? ['read'],
            // 安全等级
            'security_level' => 'high',
            // 刷新令牌（可选）
            'refresh_token' => bin2hex(random_bytes(32)),
            // 自定义声明
            'custom' => $additionalClaims['custom'] ?? []
        ];
        
        // 添加其他自定义声明
        foreach ($additionalClaims as $key => $value) {
            if (!in_array($key, ['roles', 'permissions', 'custom'])) {
                $payload[$key] = $value;
            }
        }
        
        try {
            $jwt = JWT::encode($payload, self::$secretKey, self::$algorithm);
            return [
                'success' => true,
                'token' => $jwt,
                'payload' => $payload,
                'header' => ['typ' => 'JWT', 'alg' => self::$algorithm]
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => $e->getMessage()
            ];
        }
    }
    
    /**
     * 验证JWT令牌
     */
    public static function verifyToken($token) {
        try {
            $decoded = JWT::decode($token, new Key(self::$secretKey, self::$algorithm));
            return [
                'success' => true,
                'payload' => json_decode(json_encode($decoded), true)
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => $e->getMessage()
            ];
        }
    }
    
    /**
     * 检测设备类型
     */
    private static function detectDevice() {
        $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? '';
        
        if (preg_match('/mobile/i', $userAgent)) {
            return 'mobile';
        } elseif (preg_match('/tablet/i', $userAgent)) {
            return 'tablet';
        } else {
            return 'desktop';
        }
    }
    
    /**
     * 生成刷新令牌
     */
    public static function generateRefreshToken($userId) {
        $now = time();
        $refreshPayload = [
            'sub' => (string)$userId,
            'type' => 'refresh',
            'iat' => $now,
            'exp' => $now + (30 * 24 * 60 * 60), // 30天
            'jti' => bin2hex(random_bytes(16))
        ];
        
        return JWT::encode($refreshPayload, self::$secretKey, self::$algorithm);
    }
    
    /**
     * 生成管理员令牌
     */
    public static function generateAdminToken($userId, $username) {
        return self::generateToken($userId, $username, [
            'roles' => ['admin', 'user'],
            'permissions' => ['read', 'write', 'delete', 'admin'],
            'custom' => [
                'admin_level' => 'super',
                'access_all' => true,
                'can_manage_users' => true,
                'can_view_logs' => true
            ]
        ]);
    }
    
    /**
     * 生成API访问令牌
     */
    public static function generateAPIToken($userId, $apiScope) {
        return self::generateToken($userId, "api_user_$userId", [
            'roles' => ['api'],
            'permissions' => ['api_access'],
            'custom' => [
                'api_scope' => $apiScope,
                'rate_limit' => '1000/hour',
                'api_version' => 'v1'
            ]
        ]);
    }
}

// 示例用法
echo "=== JWT 安全令牌生成器 ===\n\n";

// 生成普通用户令牌
echo "1. 生成普通用户令牌:\n";
$userToken = JWTGenerator::generateToken(123, 'student001');
if ($userToken['success']) {
    echo "✅ 生成成功!\n";
    echo "Token: " . substr($userToken['token'], 0, 50) . "...\n";
    echo "Payload包含的字段: " . implode(', ', array_keys($userToken['payload'])) . "\n\n";
} else {
    echo "❌ 生成失败: " . $userToken['error'] . "\n\n";
}

// 生成管理员令牌
echo "2. 生成管理员令牌:\n";
$adminToken = JWTGenerator::generateAdminToken(456, 'admin001');
if ($adminToken['success']) {
    echo "✅ 生成成功!\n";
    echo "Token: " . substr($adminToken['token'], 0, 50) . "...\n";
    echo "权限: " . implode(', ', $adminToken['payload']['permissions']) . "\n";
    echo "角色: " . implode(', ', $adminToken['payload']['roles']) . "\n\n";
} else {
    echo "❌ 生成失败: " . $adminToken['error'] . "\n\n";
}

// 生成API令牌
echo "3. 生成API访问令牌:\n";
$apiToken = JWTGenerator::generateAPIToken(789, 'read_write');
if ($apiToken['success']) {
    echo "✅ 生成成功!\n";
    echo "Token: " . substr($apiToken['token'], 0, 50) . "...\n";
    echo "API范围: " . $apiToken['payload']['custom']['api_scope'] . "\n\n";
} else {
    echo "❌ 生成失败: " . $apiToken['error'] . "\n\n";
}

// 验证令牌
echo "4. 验证普通用户令牌:\n";
$verification = JWTGenerator::verifyToken($userToken['token']);
if ($verification['success']) {
    echo "✅ 验证成功!\n";
    echo "用户ID: " . $verification['payload']['sub'] . "\n";
    echo "用户名: " . $verification['payload']['username'] . "\n";
    echo "过期时间: " . date('Y-m-d H:i:s', $verification['payload']['exp']) . "\n";
    echo "客户端IP: " . $verification['payload']['client']['ip'] . "\n\n";
} else {
    echo "❌ 验证失败: " . $verification['error'] . "\n\n";
}

// 生成刷新令牌
echo "5. 生成刷新令牌:\n";
$refreshToken = JWTGenerator::generateRefreshToken(123);
echo "刷新令牌: " . substr($refreshToken, 0, 50) . "...\n\n";

echo "=== 生成完成 ===\n";
echo "注意: 请将生成的令牌存储在安全的地方，并在生产环境中使用环境变量来管理密钥。\n";
?>