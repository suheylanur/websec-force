import requests
from urllib.parse import urlparse

DEFAULT_TIMEOUT = 10
DEFAULT_USER_AGENT = "WebSecForge/0.1"
#10 saniyeyik zaman asimi

def validate_url(url:str)-> str:
    #URL i dogrula
    if not isinstance(url,str)or not url.strip():
        raise ValueError("URL can not be empty.")
    #url bos veya sadece bosluklardan mi olusuyor
    url = url.strip()
    parsed_url = urlparse(url)
    
    if any(char.isspace() for char in url):
            raise ValueError("URL can not contain whitespace.")
        #URL in herhangi bir yerinde bosluk var mi
    
    if parsed_url.scheme not in ("http","https"):
        raise ValueError("URL must be HTTP or HTTPS.")
    
    if not parsed_url.hostname:
        raise ValueError("URL must contain a valid hostname")
    
    return url
  
def fetch_url(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    verify: bool = True,
    allow_redirects: bool = True,
    headers: dict[str, str] | None = None,
) -> requests.Response:
    """HTTP GET istegi gonderir ve server response dondurur."""
    url = validate_url(url)
    request_headers = {"User-Agent": DEFAULT_USER_AGENT}
    if headers:
        request_headers.update(headers)
    try:
        response = requests.get(
            url,
            timeout=timeout,
            verify=verify,
            allow_redirects=allow_redirects,
            headers=request_headers,
        )
        return response
    except requests.exceptions.Timeout as error:
        # eger istek zaman asiminia ugrarsa
        raise RuntimeError(f"Request timed out after {timeout} seconds") from error
    except requests.exceptions.SSLError as error:
        raise RuntimeError(f"SSL verification failed: {error}") from error
    except requests.exceptions.ConnectionError as error:
        # eger DNS cozumleme veya baglanti kurmada hata varsa
        raise RuntimeError("Could not connect to the target server.") from error
    except requests.exceptions.RequestException as error:
        # diger request kaynakli hatalar
        raise RuntimeError(f"HTTP request failed: {error}") from error