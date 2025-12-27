<?php
// 引入Composer自动加载
require_once __DIR__ . '/vendor/autoload.php';

// 使用JWT库
use Firebase\JWT\JWT;

// 设置PHP错误处理
ini_set('display_errors', 1);
ini_set('log_errors', 1);

// 设置响应头为JSON格式
header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff'); // 防止浏览器猜测内容类型

// 允许跨域请求
header('Access-Control-Allow-Origin: https://miao.zone');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type,Authorization,Token');


// 处理OPTIONS请求
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    exit;
}

// 数据库连接
$dbPath = __DIR__ . '/todo.db';
$db = new PDO('sqlite:' . $dbPath);
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);

// JWT配置
$JWT_SECRET = 'MyVeryComplexSecretKeyForJWTTokenGeneration_2025!@#$%^&*()_+{}|:<>?[]\\;\'",./';
$JWT_ALGORITHM = 'HS256';
$JWT_EXPIRY = 3600; // 令牌过期时间（秒）

// 生成JWT令牌
function generateJwt($userId, $username) {
    global $JWT_SECRET, $JWT_ALGORITHM, $JWT_EXPIRY;
    
    $payload = [
        'iss' => $_SERVER['SERVER_NAME'], // 签发者
        'aud' => $_SERVER['SERVER_NAME'], // 接收者
        'iat' => time(), // 签发时间
        'exp' => time() + $JWT_EXPIRY, // 过期时间
        'sub' => $userId, // 主题（用户ID）
        'username' => $username // 用户名
    ];
    
    return JWT::encode($payload, $JWT_SECRET, $JWT_ALGORITHM);
}

// 验证JWT令牌
function validateJwt($token) {
    global $JWT_SECRET, $JWT_ALGORITHM;
    
    try {
        $decoded = JWT::decode($token, $JWT_SECRET, [$JWT_ALGORITHM]);
        return (array) $decoded;
    } catch (Exception $e) {
        throw new Exception('无效的令牌: ' . $e->getMessage());
    }
}

// 从请求中获取JWT令牌
function getJwtFromRequest() {
    // 从Authorization头获取令牌
    if (isset($_SERVER['HTTP_AUTHORIZATION'])) {
        $authHeader = $_SERVER['HTTP_AUTHORIZATION'];
        $parts = explode(' ', $authHeader);
        if (count($parts) === 2 && strtolower($parts[0]) === 'bearer') {
            return $parts[1];
        }
    }
    
    // 从请求参数获取令牌（作为备选）
    return $_POST['token'] ?? $_GET['token'] ?? null;
}

// 辅助函数：获取当前用户ID
function getCurrentUserId() {
    $token = getJwtFromRequest();
    if (!$token) {
        return null;
    }
    
    try {
        $decoded = validateJwt($token);
        return $decoded['sub'];
    } catch (Exception $e) {
        return null;
    }
}

// JWT验证中间件
function authenticateJwt() {
    $token = getJwtFromRequest();
    if (!$token) {
        throw new Exception('未提供认证令牌');
    }
    
    try {
        $decoded = validateJwt($token);
        return $decoded;
    } catch (Exception $e) {
        throw new Exception('认证失败: ' . $e->getMessage());
    }
}

// 获取请求参数
$action = $_GET['action'] ?? '';
$requestBody = json_decode(file_get_contents('php://input'), true) ?? [];
$requestBody['user_id'] = $requestBody['user_id'] ?? getCurrentUserId();

// API路由处理
try {
    // 需要JWT认证的API列表
    $protectedActions = [
        'getSubjects',
        'addSubject',
        'deleteSubject',
        'getTasks',
        'addTask',
        'toggleComplete',
        'deleteTask',
        'addTestData'
    ];
    
    // 对需要认证的API进行JWT验证
    if (in_array($action, $protectedActions)) {
        authenticateJwt();
    }
    
    switch ($action) {
        // 获取所有科目
        case 'getSubjects':
            $userId = $requestBody['user_id'];
            $stmt = $db->prepare('SELECT * FROM subjects WHERE user_id = ? ORDER BY is_top DESC, name');
            $stmt->execute([$userId]);
            $subjects = $stmt->fetchAll();
            echo json_encode($subjects);
            break;
            
        // 添加科目
        case 'addSubject':
            $userId = $requestBody['user_id'];
            //throw new Exception($requestBody['user_id']);
            if (is_null($userId)) {
                throw new Exception('用户未登录！');
            }
            $name = $requestBody['name'] ?? '';
            $color = $requestBody['color'] ?? '';
            $isTop = $requestBody['isTop'] ?? 0;
            
            if (empty($name) || empty($color)) {
                throw new Exception('科目名称和颜色不能为空');
            }
            
            // 检查当前用户是否已存在同名科目
            $stmt = $db->prepare('SELECT id FROM subjects WHERE user_id = ? AND name = ?');
            $stmt->execute([$userId, $name]);
            if ($stmt->fetch()) {
                throw new Exception('当前用户已存在同名科目');
            }
            
            $stmt = $db->prepare('INSERT INTO subjects (user_id, name, color, is_top) VALUES (?, ?, ?, ?)');
            $stmt->execute([$userId, $name, $color, $isTop]);
            
            echo json_encode(['success' => true, 'message' => '科目添加成功']);
            break;
            
        // 删除科目
        case 'deleteSubject':
            $userId = $requestBody['user_id'];
            $name = $requestBody['name'] ?? '';
            
            if (empty($name)) {
                throw new Exception('科目名称不能为空');
            }
            
            // 不允许删除置顶科目
            if ($name === '置顶') {
                throw new Exception('置顶科目不能删除');
            }
            
            // 检查是否有任务使用该科目
            $stmt = $db->prepare('SELECT id FROM subjects WHERE name = ? AND user_id = ?');
            $stmt->execute([$name, $userId]);
            $subject = $stmt->fetch();
            
            if (!$subject) {
                throw new Exception('科目不存在或无权访问');
            }
            
            $subjectId = $subject['id'];
            
            $stmt = $db->prepare('SELECT COUNT(*) as count FROM tasks WHERE subject_id = ? AND user_id = ?');
            $stmt->execute([$subjectId, $userId]);
            $taskCount = $stmt->fetch()['count'];
            
            if ($taskCount > 0) {
                throw new Exception('该科目已被任务使用，无法删除');
            }
            
            // 删除科目
            $stmt = $db->prepare('DELETE FROM subjects WHERE id = ? AND user_id = ?');
            $stmt->execute([$subjectId, $userId]);
            
            echo json_encode(['success' => true, 'message' => '科目删除成功']);
            break;
            
        // 获取所有任务
        case 'getTasks':
            $userId = $requestBody['user_id'];
            $stmt = $db->prepare('SELECT t.*, s.name as subject_name, s.color as subject_color FROM tasks t LEFT JOIN subjects s ON t.subject_id = s.id WHERE t.user_id = ?');
            $stmt->execute([$userId]);
            $tasks = $stmt->fetchAll();
            
            // 解析completedDays为JSON对象并移除原始字段
            foreach ($tasks as &$task) {
                // 检查原始字段是否存在且不为NULL
                if (isset($task['completed_days']) && !is_null($task['completed_days'])) {
                    $decoded = json_decode($task['completed_days'], true);
                    // 确保解码后是对象类型，如果JSON解析失败或不是对象，则使用空对象
                    $task['completedDays'] = (is_array($decoded) || is_object($decoded)) ? $decoded : [];
                } else {
                    // 如果没有completed_days字段或值为NULL，初始化一个空对象
                    $task['completedDays'] = [];
                }
                // 移除原始的JSON字符串字段，避免前端数据混淆
                unset($task['completed_days']);
            }
            
            echo json_encode($tasks);
            break;
            
        // 添加任务
        case 'addTask':
            $userId = $requestBody['user_id'];
            $text = $requestBody['text'] ?? '';
            $subjectId = $requestBody['subjectId'] ?? 0;
            $startDate = $requestBody['startDate'] ?? '';
            $endDate = $requestBody['endDate'] ?? '';
            $completedDays = $requestBody['completedDays'] ?? [];
            
            if (empty($text) || $subjectId === 0 || empty($startDate) || empty($endDate)) {
                throw new Exception('任务内容、科目和日期不能为空');
            }
            
            // 将completedDays转换为JSON字符串
            $completedDaysJson = json_encode($completedDays);
            
            $stmt = $db->prepare('INSERT INTO tasks (user_id, subject_id, text, start_date, end_date, completed_days) VALUES (?, ?, ?, ?, ?, ?)');
            $stmt->execute([$userId, $subjectId, $text, $startDate, $endDate, $completedDaysJson]);
            
            $taskId = $db->lastInsertId();
            echo json_encode(['success' => true, 'message' => '任务添加成功', 'id' => $taskId]);
            break;
            
        // 切换任务完成状态
        case 'toggleComplete':
            $userId = $requestBody['user_id'];
            $taskId = $requestBody['id'] ?? 0;
            $dateStr = $requestBody['dateStr'] ?? '';
            
            if ($taskId === 0 || empty($dateStr)) {
                throw new Exception('任务ID和日期不能为空');
            }
            
            // 获取当前任务并验证用户权限
            $stmt = $db->prepare('SELECT completed_days FROM tasks WHERE id = ? AND user_id = ?');
            $stmt->execute([$taskId, $userId]);
            $task = $stmt->fetch();
            
            if (!$task) {
                throw new Exception('任务不存在或无权访问');
            }
            
            // 更新completedDays
            $completedDays = json_decode($task['completed_days'], true);
            $completedDays[$dateStr] = !($completedDays[$dateStr] ?? false);
            $completedDaysJson = json_encode($completedDays);
            
            $stmt = $db->prepare('UPDATE tasks SET completed_days = ? WHERE id = ? AND user_id = ?');
            $stmt->execute([$completedDaysJson, $taskId, $userId]);
            
            echo json_encode(['success' => true, 'message' => '任务状态更新成功']);
            break;
            
        // 删除任务
        case 'deleteTask':
            $userId = $requestBody['user_id'];
            $taskId = $requestBody['id'] ?? 0;
            
            if ($taskId === 0) {
                throw new Exception('任务ID不能为空');
            }
            
            $stmt = $db->prepare('DELETE FROM tasks WHERE id = ? AND user_id = ?');
            $stmt->execute([$taskId, $userId]);
            
            echo json_encode(['success' => true, 'message' => '任务删除成功']);
            break;
            
        // 添加测试数据
        case 'addTestData':
            $userId = $requestBody['user_id'];
            
            // 获取当前用户的科目列表
            $stmt = $db->prepare('SELECT id FROM subjects WHERE user_id = ?');
            $stmt->execute([$userId]);
            $subjects = $stmt->fetchAll();
            $subjectIds = array_column($subjects, 'id');
            
            if (empty($subjectIds)) {
                throw new Exception('请先添加科目');
            }
            
            $db->beginTransaction();
            
            // 生成100条测试数据
            for ($i = 1; $i <= 100; $i++) {
                $randomSubjectId = $subjectIds[array_rand($subjectIds)];
                
                // 随机生成开始日期（当前日期前后3天内）
                $randomDaysOffset = mt_rand(-3, 3);
                $startDate = new DateTime();
                $startDate->modify(sprintf('%+d days', $randomDaysOffset));
                $startDateStr = $startDate->format('Y-m-d');
                
                // 随机生成结束日期（开始日期后1-3天内）
                $randomDuration = mt_rand(1, 3);
                $endDate = clone $startDate;
                $endDate->modify(sprintf('+%d days', $randomDuration));
                $endDateStr = $endDate->format('Y-m-d');
                
                // 初始化completedDays对象
                $completedDays = [];
                $currentDate = clone $startDate;
                
                while ($currentDate <= $endDate) {
                    $dateStr = $currentDate->format('Y-m-d');
                    $completedDays[$dateStr] = mt_rand(0, 100) > 70; // 30%的概率已完成
                    $currentDate->modify('+1 day');
                }
                
                $stmt = $db->prepare('INSERT INTO tasks (user_id, subject_id, text, start_date, end_date, completed_days) VALUES (?, ?, ?, ?, ?, ?)');
                $stmt->execute([
                    $userId,
                    $randomSubjectId,
                    sprintf('测试任务 %d: 这是一条自动生成的测试数据', $i),
                    $startDateStr,
                    $endDateStr,
                    json_encode($completedDays)
                ]);
            }
            
            $db->commit();
            echo json_encode(['success' => true, 'message' => '已成功添加100条测试数据！']);
            break;
            
        // 用户注册
        case 'register':
            $username = $requestBody['username'] ?? '';
            $password = $requestBody['password'] ?? '';
            
            if (empty($username) || empty($password)) {
                throw new Exception('用户名和密码不能为空');
            }
            
            // 检查用户名是否已存在
            $stmt = $db->prepare('SELECT id FROM users WHERE username = ?');
            $stmt->execute([$username]);
            if ($stmt->fetch()) {
                throw new Exception('用户名已存在');
            }
            
            // 加密密码并创建用户
            $hashedPassword = password_hash($password, PASSWORD_DEFAULT);
            $stmt = $db->prepare('INSERT INTO users (username, password) VALUES (?, ?)');
            $stmt->execute([$username, $hashedPassword]);
            
            $userId = $db->lastInsertId();
            
            // 生成JWT令牌
            $token = generateJwt($userId, $username);
            
            echo json_encode(['success' => true, 'message' => '注册成功', 'user_id' => $userId, 'username' => $username, 'token' => $token]);
            break;
            
        // 用户登录
        case 'login':
            $username = $requestBody['username'] ?? '';
            $password = $requestBody['password'] ?? '';
            
            if (empty($username) || empty($password)) {
                throw new Exception('用户名和密码不能为空');
            }
            
            // 验证用户
            $stmt = $db->prepare('SELECT id, username, password FROM users WHERE username = ?');
            $stmt->execute([$username]);
            $user = $stmt->fetch();
            
            if (!$user || !password_verify($password, $user['password'])) {
                throw new Exception('用户名或密码错误');
            }
            
            // 生成JWT令牌
            $token = generateJwt($user['id'], $user['username']);
            
            echo json_encode(['success' => true, 'message' => '登录成功', 'user_id' => $user['id'], 'username' => $user['username'], 'token' => $token]);
            break;
            
        default:
            throw new Exception('无效的API请求');
    }
} catch (Exception $e) {
    // 返回错误信息
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => $e->getMessage()]);
}

// 关闭数据库连接
$db = null;
?>