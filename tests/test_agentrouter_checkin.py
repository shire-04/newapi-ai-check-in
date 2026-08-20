"""agentrouter 这类阿里云 WAF 站点的兜底逻辑

WAF 会给 curl_cffi 的接口请求返回滑块验证页（HTML），只有真浏览器能跑完它的 JS 挑战，
所以接口拿到非 JSON 响应时必须回退到浏览器重试。
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from checkin import CheckIn
from utils.browser_utils import to_browser_cookies
from utils.config import AccountConfig, ProviderConfig


def make_checkin() -> CheckIn:
	provider = ProviderConfig(
		name='agentrouter',
		origin='https://agentrouter.org',
		auth_state_path='/api/oauth/state',
		check_in_path=None,
		aliyun_captcha=True,
		bypass_method='waf_cookies',
	)
	return CheckIn('test account', AccountConfig(), provider)


def test_agentrouter_provider_uses_waf_bypass():
	provider = ProviderConfig.from_dict(
		'agentrouter',
		{'origin': 'https://agentrouter.org', 'bypass_method': 'waf_cookies'},
	)

	assert provider.needs_waf_cookies() is True
	# 没有签到接口：额度不是靠 POST 签到拿到的
	assert provider.needs_manual_check_in() is False


def test_to_browser_cookies_uses_provider_domain():
	cookies = to_browser_cookies({'session': 'abc', 'acw_tc': 'def'}, 'https://agentrouter.org')

	assert [c['name'] for c in cookies] == ['session', 'acw_tc']
	assert {c['domain'] for c in cookies} == {'agentrouter.org'}
	assert all(c['path'] == '/' and c['secure'] for c in cookies)


def test_to_browser_cookies_skips_empty_values():
	assert to_browser_cookies({'session': '', 'acw_tc': 'def'}, 'https://agentrouter.org') == [
		{
			'name': 'acw_tc',
			'value': 'def',
			'domain': 'agentrouter.org',
			'path': '/',
			'secure': True,
			'httpOnly': False,
			'sameSite': 'Lax',
		}
	]


def test_resolve_user_info_converts_quota():
	result = make_checkin()._resolve_user_info(
		{'success': True, 'data': {'quota': 12500000, 'used_quota': 500000, 'bonus_quota': 0}}
	)

	assert result == {
		'success': True,
		'quota': 25.0,
		'used_quota': 1.0,
		'bonus_quota': 0.0,
		'display': 'Current balance: $25.0, Used: $1.0, Bonus: $0.0',
	}


def test_resolve_user_info_reports_api_error():
	result = make_checkin()._resolve_user_info({'success': False, 'message': '无权进行此操作'})

	assert result['success'] is False
	assert '无权进行此操作' in result['error']


@patch('checkin.response_resolve', return_value=None)
def test_user_info_falls_back_to_browser_on_waf_html(mock_response_resolve):
	"""WAF 拦截页是 HTTP 200 + HTML，必须回退浏览器而不是直接报失败"""
	checkin = make_checkin()
	browser_result = {'success': True, 'quota': 25.0, 'used_quota': 0, 'bonus_quota': 0, 'display': 'ok'}
	checkin.get_user_info_with_browser = AsyncMock(return_value=browser_result)

	session = MagicMock()
	session.get.return_value = MagicMock(status_code=200)
	session.cookies.get_dict.return_value = {'session': 'abc'}

	result = asyncio.run(checkin.get_user_info(session, {}))

	assert result == browser_result
	# 会话里的 cookies 要带进浏览器，否则请求是未登录的
	checkin.get_user_info_with_browser.assert_awaited_once_with({'session': 'abc'})
	mock_response_resolve.assert_called_once()


@patch('checkin.response_resolve', return_value={'success': True, 'data': {'quota': 500000}})
def test_user_info_skips_browser_when_json_is_returned(mock_response_resolve):
	checkin = make_checkin()
	checkin.get_user_info_with_browser = AsyncMock()

	session = MagicMock()
	session.get.return_value = MagicMock(status_code=200)

	result = asyncio.run(checkin.get_user_info(session, {}))

	assert result['success'] is True
	assert result['quota'] == 1.0
	checkin.get_user_info_with_browser.assert_not_awaited()


@patch('checkin.response_resolve', return_value=None)
def test_auth_state_falls_back_to_browser_on_html(mock_response_resolve):
	checkin = make_checkin()
	browser_result = {'success': True, 'state': 'state', 'cookies': []}
	checkin.get_auth_state_with_browser = AsyncMock(return_value=browser_result)

	session = MagicMock()
	session.get.return_value = MagicMock(status_code=200)

	result = asyncio.run(checkin.get_auth_state(session, {}))

	assert result == browser_result
	checkin.get_auth_state_with_browser.assert_awaited_once()
