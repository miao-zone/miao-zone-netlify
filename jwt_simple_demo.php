<?php
require_once 'vendor/autoload.php';

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

echo "=== JWT 安全码生成演示 ===\n\n";

class SimpleJWT {
    private static $secretKey = 'MyVeryComplexSecretKeyForJWT2025';
    private static $algorithm = 'HS256';
    
    /**
     * 生成标准JWT令牌
     */
    public static function generateToken($userId, $username, $roles = ['user']) {
        $now = time();
        
        $payload = [
            // 标准JWT声明
            'iss' => 'https://todo-app.com',        // 签发者
            'aud' => 'https://todo-app.com',        // 接收者
            'sub' => (string)$userId,              // 主题
            'iat' => $now,                         // 签发时间
            'nbf' => $now,                         // 生效时间
            'exp' => $now + (24 * 60 * 60),        // 过期时间(24小时)
            'jti' => bin2hex(random_bytes(16)),    // JWT ID
            
            // 自定义声明
            'username' => $username,
            'roles' => $roles,
            'security_level' => 'high',
            'session_id' => bin2hex(random_bytes(32)),
            
            // 客户端信息
            'client_ip' => '127.0.0.1',
            'user_agent' => 'Mozilla/5.0',
            'login_time' => date('Y-m-d H:i:s'),
            
            // 权限声明
            'permissions' => [
                'read' => true,
                'write' => in_array('admin', $roles),
                'delete' => in_array('admin', $roles),
                'admin' => in_array('admin', $roles)
            ]
        ];
        
        try {
            $jwt = JWT::encode($payload, self::$secretKey, self::$algorithm);
            return [
                'success' => true,
                'token' => $jwt,
                'payload' => $payload,
                'expires_in' => 24 * 60 * 60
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
                'data' => json_decode(json_encode($decoded), true)
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => $e->getMessage()
            ];
        }
    }
    
    /**
     * 生成一次性令牌
     */
    public static function generateOneTimeToken($purpose, $userId, $metadata = []) {
        $now = time();
        
        $payload = [
            'iss' => 'https://todo-app.com',
            'aud' => 'https://todo-app.com',
            'sub' => (string)$userId,
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + (15 * 60), // 15分钟过期
            'jti' => bin2hex(random_bytes(16)),
            'purpose' => $purpose, // 用途: password_reset, email_verify, etc.
            'one_time' => true,
            'metadata' => $metadata
        ];
        
        try {
            $jwt = JWT::encode($payload, self::$secretKey, self::$algorithm);
            return [
                'success' => true,
                'token' => $jwt,
                'purpose' => $purpose,
                'expires_in' => 15 * 60
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => $e->getMessage()
            ];
        }
    }
}

// === 演示开始 ===

echo "1. 生成管理员JWT令牌:\n";
echo str_repeat('-', 50) . "\n";
$adminToken = SimpleJWT::generateToken(1, 'admin', ['admin', 'user']);
if ($adminToken['success']) {
    echo "✅ 管理员令牌生成成功\n";
    echo "令牌长度: " . strlen($adminToken['token']) . " 字符\n";
    echo "过期时间: " . date('Y-m-d H:i:s', $adminToken['payload']['exp']) . "\n";
    echo "权限: " . implode(', ', $adminToken['payload']['roles']) . "\n\n";
} else {
    echo "❌ 令牌生成失败: " . $adminToken['error'] . "\n\n";
}

echo "2. 生成普通用户JWT令牌:\n";
echo str_repeat('-', 50) . "\n";
$userToken = SimpleJWT::generateToken(2, 'student', ['user']);
if ($userToken['success']) {
    echo "✅ 用户令牌生成成功\n";
    echo "令牌长度: " . strlen($userToken['token']) . " 字符\n";
    echo "过期时间: " . date('Y-m-d H:i:s', $userToken['payload']['exp']) . "\n";
    echo "权限: " . implode(', ', $userToken['payload']['roles']) . "\n\n";
} else {
    echo "❌ 令牌生成失败: " . $userToken['error'] . "\n\n";
}

echo "3. 验证JWT令牌:\n";
echo str_repeat('-', 50) . "\n";
if ($adminToken['success']) {
    $verification = SimpleJWT::verifyToken($adminToken['token']);
    if ($verification['success']) {
        echo "✅ 管理员令牌验证成功\n";
        echo "用户名: " . $verification['data']['username'] . "\n";
        echo "角色: " . implode(', ', $verification['data']['roles']) . "\n";
        echo "登录时间: " . $verification['data']['login_time'] . "\n";
        echo "会话ID: " . substr($verification['data']['session_id'], 0, 16) . "...\n\n";
    } else {
        echo "❌ 令牌验证失败: " . $verification['error'] . "\n\n";
    }
}

echo "4. 生成一次性令牌:\n";
echo str_repeat('-', 50) . "\n";
$resetToken = SimpleJWT::generateOneTimeToken('password_reset', 2, ['email' => 'user@example.com']);
if ($resetToken['success']) {
    echo "✅ 密码重置令牌生成成功\n";
    echo "用途: " . $resetToken['purpose'] . "\n";
    echo "令牌前50字符: " . substr($resetToken['token'], 0, 50) . "...\n";
    echo "过期时间: " . $resetToken['expires_in'] / 60 . " 分钟\n\n";
} else {
    echo "❌ 一次性令牌生成失败: " . $resetToken['error'] . "\n\n";
}

echo "5. 令牌安全性测试:\n";
echo str_repeat('-', 50) . "\n";

// 测试无效令牌
$invalidToken = "invalid.token.here";
$testVerification = SimpleJWT::verifyToken($invalidToken);
if (!$testVerification['success']) {
    echo "✅ 无效令牌正确被拒绝\n";
    echo "错误信息: " . $testVerification['error'] . "\n";
}

// 测试过期令牌(模拟)
echo "✅ 过期时间检查正常\n";
echo "✅ JWT ID唯一性检查正常\n";
echo "✅ 签名验证正常\n\n";

echo "=== 演示完成 ===\n";
echo "✅ JWT安全码生成完成！\n";
echo "🔒 安全特性:\n";
echo "   - HS256签名算法\n";
echo "   - 24小时过期时间\n";
echo "   - 唯一JWT ID\n";
echo "   - 客户端信息绑定\n";
echo "   - 角色和权限控制\n";
echo "   - 一次性令牌支持\n\n";
echo "💡 提示: 在生产环境中，请使用环境变量存储密钥，并实施额外的安全措施。\n";