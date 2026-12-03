"""Regression tests: normal redirect responses must still work after CVE-2024-42353 fix."""
import io, sys, os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))


def _fake_environ(host='localhost', path='/'):
    return {
        'REQUEST_METHOD': 'GET', 'PATH_INFO': path, 'SCRIPT_NAME': '',
        'SERVER_NAME': host, 'SERVER_PORT': '80',
        'wsgi.url_scheme': 'http', 'wsgi.input': io.BytesIO(b''),
        'wsgi.errors': sys.stderr, 'HTTP_ACCEPT': 'text/html',
        'HTTP_HOST': host,
    }


def test_absolute_http_redirect_still_works():
    from webob.exc import HTTPFound
    exc = HTTPFound(location='http://example.com/new')
    responses = []
    body = b''.join(exc(_fake_environ(), lambda s, h: responses.append((s, h))))
    assert b'example.com' in body
    assert responses[0][0].startswith('302')


def test_absolute_https_redirect_still_works():
    from webob.exc import HTTPMovedPermanently
    exc = HTTPMovedPermanently(location='https://example.com/')
    responses = []
    body = b''.join(exc(_fake_environ(), lambda s, h: responses.append((s, h))))
    assert b'example.com' in body
    assert responses[0][0].startswith('301')


def test_relative_path_redirect_still_works():
    from webob.exc import HTTPFound
    exc = HTTPFound(location='/new-page')
    responses = []
    body = b''.join(exc(_fake_environ(host='myapp.com', path='/old'), lambda s, h: responses.append((s, h))))
    assert responses[0][0].startswith('302')
    loc = dict(responses[0][1]).get('Location', '')
    assert 'new-page' in loc


def test_crlf_still_rejected():
    from webob.exc import HTTPFound
    with pytest.raises(ValueError):
        HTTPFound(location='http://example.com/\r\nX-Evil: injected')
