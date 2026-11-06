export interface ParsedDeviceInfo {
  type: 'desktop' | 'mobile' | 'tablet' | 'bot' | 'other';
  browser: string;
  os: string;
}

export function parseUserAgent(ua?: string): ParsedDeviceInfo {
  if (!ua || typeof ua !== 'string') {
    return {
      type: 'other',
      browser: 'Unknown Browser',
      os: 'Unknown OS',
    };
  }

  // 1. Detect device type
  let type: 'desktop' | 'mobile' | 'tablet' | 'bot' | 'other' = 'desktop';
  if (/bot|crawler|spider|curl|wget/i.test(ua)) {
    type = 'bot';
  } else if (/ipad|tablet|(android(?!.*mobile))/i.test(ua)) {
    type = 'tablet';
  } else if (/mobi|iphone|ipod|android.*mobile|blackberry|iemobile|opera mini/i.test(ua)) {
    type = 'mobile';
  }

  // 2. Detect OS
  let os = 'Unknown OS';
  if (/iphone|ipad|ipod/i.test(ua)) {
    os = 'iOS';
  } else if (/macintosh|mac os x/i.test(ua)) {
    os = 'macOS';
  } else if (/windows nt 10\.0/i.test(ua)) {
    os = 'Windows 10/11';
  } else if (/windows/i.test(ua)) {
    os = 'Windows';
  } else if (/android/i.test(ua)) {
    os = 'Android';
  } else if (/cros/i.test(ua)) {
    os = 'Chrome OS';
  } else if (/linux/i.test(ua)) {
    os = 'Linux';
  }

  // 3. Detect Browser
  let browser = 'Unknown Browser';
  if (/edg\//i.test(ua)) {
    browser = 'Edge';
  } else if (/opr\/|opera/i.test(ua)) {
    browser = 'Opera';
  } else if (/postmanruntime/i.test(ua)) {
    browser = 'Postman';
  } else if (/chrome|crios/i.test(ua) && !/edg\//i.test(ua)) {
    browser = 'Chrome';
  } else if (/safari/i.test(ua) && !/chrome|crios/i.test(ua)) {
    browser = 'Safari';
  } else if (/firefox|fxios/i.test(ua)) {
    browser = 'Firefox';
  } else if (/curl/i.test(ua)) {
    browser = 'cURL';
  }

  return {
    type,
    browser,
    os,
  };
}
