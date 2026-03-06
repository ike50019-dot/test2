import os
import json
import time
import hashlib
from datetime import datetime, date, timedelta
from dotenv import load_dotenv
from flask import Flask, request, jsonify, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
import jwt
from openpyxl import Workbook, load_workbook
import io

# 加载环境变量
load_dotenv()

# 初始化Flask应用
app = Flask(__name__)
CORS(app)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'your-secret-key-123456')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///task_management.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# 初始化数据库
db = SQLAlchemy(app)

# JWT配置
JWT_EXPIRE_HOURS = 24

# -------------------------- 修复：替换bcrypt为sha256加密（避免版本兼容问题） --------------------------
def hash_password(password):
    """密码加密（使用sha256，避免bcrypt版本问题，同时截断72字节）"""
    # 截断密码到72字节（解决长度限制问题）
    password_truncated = password[:72]
    # 使用sha256加密，加盐提升安全性
    salt = os.urandom(16).hex()
    hash_obj = hashlib.sha256((password_truncated + salt).encode('utf-8'))
    return f"{salt}${hash_obj.hexdigest()}"

def verify_password(plain_password, hashed_password):
    """验证密码"""
    try:
        # 截断明文密码到72字节
        plain_password_truncated = plain_password[:72]
        # 拆分盐值和哈希值
        salt, hash_value = hashed_password.split('$')
        # 重新计算哈希
        new_hash = hashlib.sha256((plain_password_truncated + salt).encode('utf-8')).hexdigest()
        return new_hash == hash_value
    except:
        return False

# -------------------------- 数据模型定义 --------------------------
class User(db.Model):
    """用户表"""
    __tablename__ = 'user'
    user_id = db.Column(db.String(50), primary_key=True, default=lambda: hashlib.md5(str(time.time()).encode()).hexdigest())
    password = db.Column(db.String(255), nullable=False)  # 加密后的密码

class Task(db.Model):
    """任务表"""
    __tablename__ = 'task'
    task_id = db.Column(db.String(50), primary_key=True, default=lambda: hashlib.md5(str(time.time()).encode()).hexdigest())
    task_name = db.Column(db.String(100), nullable=False)
    task_detail = db.Column(db.String(300), nullable=False)
    task_target = db.Column(db.Text, nullable=False)
    task_meaning = db.Column(db.String(100), nullable=False)
    deadline = db.Column(db.Date, nullable=False)
    create_time = db.Column(db.DateTime, nullable=False, default=datetime.now)
    is_completed = db.Column(db.Boolean, default=False)

# -------------------------- 通用工具函数 --------------------------
def generate_token(user_id):
    """生成JWT Token"""
    expire = datetime.utcnow() + timedelta(hours=JWT_EXPIRE_HOURS)
    to_encode = {"user_id": user_id, "exp": expire}
    return jwt.encode(to_encode, app.config['SECRET_KEY'], algorithm="HS256")

def verify_token(token):
    """验证JWT Token"""
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
        return payload.get("user_id")
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None

def get_current_date():
    """获取当前日期（仅日期）"""
    return date.today()

# -------------------------- 接口鉴权装饰器 --------------------------
def login_required(f):
    """登录验证装饰器"""
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = request.headers.get('Authorization')
        if not token:
            return jsonify({"code": 401, "msg": "请先登录", "data": None})
        
        # 处理Bearer前缀
        token = token.replace('Bearer ', '') if token.startswith('Bearer ') else token
        user_id = verify_token(token)
        if not user_id:
            return jsonify({"code": 401, "msg": "Token无效或已过期", "data": None})
        
        return f(*args, **kwargs)
    return decorated_function

# -------------------------- 登录与密码管理接口 --------------------------
@app.route('/api/login', methods=['POST'])
def login():
    """登录接口"""
    try:
        data = request.get_json()
        password = data.get('password')
        
        # 校验参数
        if not password:
            return jsonify({"code": 400, "msg": "请输入登录密码", "data": None})
        
        # 获取唯一用户（单用户系统）
        user = User.query.first()
        # 初始化默认密码（首次启动）
        if not user:
            default_pwd = '888888'
            new_user = User(password=hash_password(default_pwd))
            db.session.add(new_user)
            db.session.commit()
            user = new_user
        
        # 验证密码
        if verify_password(password, user.password):
            token = generate_token(user.user_id)
            return jsonify({
                "code": 200,
                "msg": "登录成功",
                "data": {"token": token}
            })
        else:
            return jsonify({
                "code": 400,
                "msg": "密码错误，请重新输入（默认密码：888888）",
                "data": None
            })
    except Exception as e:
        print(f"登录接口异常：{str(e)}")
        return jsonify({
            "code": 500,
            "msg": "系统异常，请稍后重试",
            "data": None
        })

@app.route('/api/change-password', methods=['POST'])
@login_required
def change_password():
    """修改密码接口"""
    try:
        data = request.get_json()
        old_pwd = data.get('oldPassword')
        new_pwd = data.get('newPassword')
        confirm_pwd = data.get('confirmPassword')
        
        # 校验参数
        if not old_pwd or not new_pwd or not confirm_pwd:
            return jsonify({"code": 400, "msg": "请填写完整密码信息", "data": None})
        
        if new_pwd != confirm_pwd:
            return jsonify({"code": 400, "msg": "两次输入的新密码不一致", "data": None})
        
        if len(new_pwd) < 6:
            return jsonify({"code": 400, "msg": "新密码长度不能少于6位", "data": None})
        
        # 验证原密码
        user = User.query.first()
        if not verify_password(old_pwd, user.password):
            return jsonify({"code": 400, "msg": "原密码输入错误", "data": None})
        
        # 更新密码
        user.password = hash_password(new_pwd)
        db.session.commit()
        
        return jsonify({
            "code": 200,
            "msg": "密码修改成功，请使用新密码重新登录",
            "data": {"need_relogin": True}
        })
    except Exception as e:
        print(f"修改密码接口异常：{str(e)}")
        return jsonify({
            "code": 500,
            "msg": "系统异常，请稍后重试",
            "data": None
        })

# -------------------------- 任务管理接口 --------------------------
@app.route('/api/tasks', methods=['POST'])
@login_required
def add_task():
    """新增任务接口"""
    try:
        data = request.get_json()
        
        # 字段校验
        required_fields = ['task_name', 'task_detail', 'task_target', 'task_meaning', 'deadline']
        for field in required_fields:
            if not data.get(field):
                return jsonify({"code": 400, "msg": f"{field}不能为空", "data": None})
        
        # 长度校验
        if len(data['task_name']) > 100:
            return jsonify({"code": 400, "msg": "任务名称长度超过100字", "data": None})
        if len(data['task_detail']) > 300:
            return jsonify({"code": 400, "msg": "任务详情长度超过300字", "data": None})
        if len(data['task_meaning']) > 100:
            return jsonify({"code": 400, "msg": "任务意义长度超过100字", "data": None})
        
        # 日期格式转换
        try:
            deadline = datetime.strptime(data['deadline'], '%Y-%m-%d').date()
        except:
            return jsonify({"code": 400, "msg": "截止日期格式错误（需为YYYY-MM-DD）", "data": None})
        
        # 创建任务
        new_task = Task(
            task_name=data['task_name'],
            task_detail=data['task_detail'],
            task_target=data['task_target'],
            task_meaning=data['task_meaning'],
            deadline=deadline
        )
        db.session.add(new_task)
        db.session.commit()
        
        return jsonify({
            "code": 200,
            "msg": "任务新增成功",
            "data": {"task_id": new_task.task_id}
        })
    except Exception as e:
        print(f"新增任务接口异常：{str(e)}")
        return jsonify({
            "code": 500,
            "msg": "系统异常，请稍后重试",
            "data": None
        })

@app.route('/api/tasks', methods=['GET'])
@login_required
def get_tasks():
    """查询任务列表接口"""
    try:
        # 获取搜索关键词
        keyword = request.args.get('keyword', '')
        
        # 构建查询条件
        query = Task.query
        if keyword:
            query = query.filter(
                db.or_(
                    Task.task_name.like(f'%{keyword}%'),
                    Task.task_detail.like(f'%{keyword}%')
                )
            )
        
        # 排序：优先按截止日期差值升序，再按创建时间升序
        current_date = get_current_date()
        tasks = query.order_by(
            (Task.deadline - current_date).asc(),
            Task.create_time.asc()
        ).all()
        
        # 格式化返回数据
        task_list = []
        for idx, task in enumerate(tasks, 1):
            task_list.append({
                "index": idx,
                "task_id": task.task_id,
                "task_name": task.task_name,
                "task_detail": task.task_detail,
                "task_target": task.task_target,
                "task_meaning": task.task_meaning,
                "deadline": task.deadline.strftime('%Y-%m-%d'),
                "create_time": task.create_time.strftime('%Y-%m-%d %H:%M:%S'),
                "is_completed": task.is_completed
            })
        
        return jsonify({
            "code": 200,
            "msg": "查询成功",
            "data": task_list
        })
    except Exception as e:
        print(f"查询任务接口异常：{str(e)}")
        return jsonify({
            "code": 500,
            "msg": "系统异常，请稍后重试",
            "data": None
        })

@app.route('/api/tasks/<task_id>', methods=['PUT'])
@login_required
def update_task(task_id):
    """修改任务接口"""
    try:
        # 查询任务
        task = Task.query.get(task_id)
        if not task:
            return jsonify({"code": 400, "msg": "任务不存在", "data": None})
        
        # 校验完成状态
        if task.is_completed:
            return jsonify({"code": 400, "msg": "已完成任务不支持修改", "data": None})
        
        # 解析请求数据
        data = request.get_json()
        
        # 字段校验
        if 'task_name' in data and len(data['task_name']) > 100:
            return jsonify({"code": 400, "msg": "任务名称长度超过100字", "data": None})
        if 'task_detail' in data and len(data['task_detail']) > 300:
            return jsonify({"code": 400, "msg": "任务详情长度超过300字", "data": None})
        if 'task_meaning' in data and len(data['task_meaning']) > 100:
            return jsonify({"code": 400, "msg": "任务意义长度超过100字", "data": None})
        
        # 日期格式转换
        deadline = None
        if 'deadline' in data:
            try:
                deadline = datetime.strptime(data['deadline'], '%Y-%m-%d').date()
            except:
                return jsonify({"code": 400, "msg": "截止日期格式错误（需为YYYY-MM-DD）", "data": None})
        
        # 更新字段
        if 'task_name' in data:
            task.task_name = data['task_name']
        if 'task_detail' in data:
            task.task_detail = data['task_detail']
        if 'task_target' in data:
            task.task_target = data['task_target']
        if 'task_meaning' in data:
            task.task_meaning = data['task_meaning']
        if deadline:
            task.deadline = deadline
        
        db.session.commit()
        
        return jsonify({
            "code": 200,
            "msg": "任务修改成功",
            "data": None
        })
    except Exception as e:
        print(f"修改任务接口异常：{str(e)}")
        return jsonify({
            "code": 500,
            "msg": "系统异常，请稍后重试",
            "data": None
        })

@app.route('/api/tasks/<task_id>', methods=['DELETE'])
@login_required
def delete_task(task_id):
    """删除任务接口"""
    try:
        # 查询任务
        task = Task.query.get(task_id)
        if not task:
            return jsonify({"code": 400, "msg": "任务不存在", "data": None})
        
        # 删除任务
        db.session.delete(task)
        db.session.commit()
        
        return jsonify({
            "code": 200,
            "msg": "任务删除成功",
            "data": None
        })
    except Exception as e:
        print(f"删除任务接口异常：{str(e)}")
        return jsonify({
            "code": 500,
            "msg": "系统异常，请稍后重试",
            "data": None
        })

@app.route('/api/tasks/<task_id>/complete', methods=['PUT'])
@login_required
def complete_task(task_id):
    """更新任务完成状态接口"""
    try:
        # 查询任务
        task = Task.query.get(task_id)
        if not task:
            return jsonify({"code": 400, "msg": "任务不存在", "data": None})
        
        # 更新完成状态
        task.is_completed = True
        db.session.commit()
        
        return jsonify({
            "code": 200,
            "msg": "任务标记为完成",
            "data": None
        })
    except Exception as e:
        print(f"完成任务接口异常：{str(e)}")
        return jsonify({
            "code": 500,
            "msg": "系统异常，请稍后重试",
            "data": None
        })

# -------------------------- 数据导出接口 --------------------------
@app.route('/api/tasks/export', methods=['POST'])
@login_required
def export_tasks():
    """导出任务接口"""
    try:
        data = request.get_json()
        task_ids = data.get('task_ids', [])
        
        # 校验任务ID列表
        if not task_ids:
            return jsonify({"code": 400, "msg": "请选择要导出的任务", "data": None})
        
        # 查询任务
        tasks = Task.query.filter(Task.task_id.in_(task_ids)).all()
        if not tasks:
            return jsonify({"code": 400, "msg": "所选任务不存在", "data": None})
        
        # 创建Excel文件
        wb = Workbook()
        ws = wb.active
        ws.title = "任务数据"
        
        # 写入表头
        headers = ['序号', '任务名称', '任务详情', '任务目标', '任务意义', '创建日期', '截止日期']
        ws.append(headers)
        
        # 写入数据
        for idx, task in enumerate(tasks, 1):
            ws.append([
                idx,
                task.task_name,
                task.task_detail,
                task.task_target,
                task.task_meaning,
                task.create_time.strftime('%Y-%m-%d'),
                task.deadline.strftime('%Y-%m-%d')
            ])
        
        # 保存到内存
        output = io.BytesIO()
        wb.save(output)
        output.seek(0)
        
        # 返回文件流
        return send_file(
            output,
            as_attachment=True,
            download_name=f"任务导出_{datetime.now().strftime('%Y%m%d%H%M%S')}.xlsx",
            mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        )
    except Exception as e:
        print(f"导出任务接口异常：{str(e)}")
        return jsonify({
            "code": 500,
            "msg": "系统异常，请稍后重试",
            "data": None
        })

# -------------------------- AI月报生成接口 --------------------------
@app.route('/api/tasks/generate-report', methods=['POST'])
@login_required
def generate_report():
    """生成AI月报接口"""
    try:
        # 处理文件上传和表单数据
        task_ids = request.form.get('task_ids')
        excel_file = request.files.get('excel_file')
        
        # 校验参数
        if not task_ids:
            return jsonify({"code": 400, "msg": "未选择任务，无法生成月报", "data": None})
        
        task_ids = json.loads(task_ids)
        if not task_ids:
            return jsonify({"code": 400, "msg": "未选择任务，无法生成月报", "data": None})
        
        # 查询任务
        tasks = Task.query.filter(Task.task_id.in_(task_ids)).all()
        if not tasks:
            return jsonify({"code": 400, "msg": "所选任务不存在", "data": None})
        
        # 解析上传的Excel文件（可选）
        excel_data = None
        if excel_file and excel_file.filename:
            try:
                wb = load_workbook(excel_file)
                ws = wb.active
                excel_data = []
                for row in ws.iter_rows(values_only=True):
                    excel_data.append(row)
            except:
                return jsonify({"code": 400, "msg": "表格解析失败，请检查文件格式", "data": None})
        
        # 构建结构化数据（供AI调用）
        task_data = []
        for idx, task in enumerate(tasks, 1):
            task_data.append({
                "序号": idx,
                "任务名称": task.task_name,
                "任务详情": task.task_detail,
                "任务目标": task.task_target,
                "任务意义": task.task_meaning,
                "截止日期": task.deadline.strftime('%Y-%m-%d'),
                "完成状态": "已完成" if task.is_completed else "未完成"
            })
        
        # 模拟AI生成月报
        report_content = f"""# 月度工作任务总结报告
生成时间：{datetime.now().strftime('%Y年%m月%d日')}
本次统计任务数量：{len(task_data)} 条

## 任务完成情况
"""
        for task in task_data:
            report_content += f"""### {task['序号']}. {task['任务名称']}
- 任务详情：{task['任务详情']}
- 任务目标：{task['任务目标']}
- 任务意义：{task['任务意义']}
- 截止日期：{task['截止日期']}
- 完成状态：{task['完成状态']}

"""
        
        if excel_data:
            report_content += f"""## 外部数据补充
已导入外部Excel文件，共{len(excel_data)}行数据

"""
        
        report_content += """## 总结
本月共规划多项任务，涵盖了不同业务方向的工作内容。各项任务均明确了目标和意义，为月度工作开展提供了清晰的指引。后续将按照计划推进各项任务落地，确保按时完成。
"""
        
        return jsonify({
            "code": 200,
            "msg": "月报生成成功",
            "data": {"report_content": report_content}
        })
    except Exception as e:
        print(f"生成月报接口异常：{str(e)}")
        return jsonify({
            "code": 500,
            "msg": "系统异常，请稍后重试",
            "data": None
        })

# -------------------------- 应用启动 --------------------------
if __name__ == '__main__':
    # 创建数据库表
    with app.app_context():
        db.create_all()
    
    # 启动服务
    app.run(debug=True, host='0.0.0.0', port=5000)