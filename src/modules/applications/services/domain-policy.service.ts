/**
 * ALE-BE-100: Centralized Domain Policy Service.
 * Provides normalized domain extraction, syntactic validation, and email domain checking.
 */
export class DomainPolicyService {
  private static readonly DOMAIN_REGEX =
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

  /**
   * Normalizes a domain string by stripping protocols, ports, trailing slashes,
   * leading '@' symbols, and lowercasing.
   */
  public normalizeDomain(rawDomain: string): string {
    if (!rawDomain || typeof rawDomain !== 'string') {
      return '';
    }

    let cleaned = rawDomain.trim().toLowerCase();

    // Remove leading '@'
    if (cleaned.startsWith('@')) {
      cleaned = cleaned.slice(1);
    }

    // Strip http:// or https:// if provided
    if (cleaned.startsWith('http://')) {
      cleaned = cleaned.slice(7);
    } else if (cleaned.startsWith('https://')) {
      cleaned = cleaned.slice(8);
    }

    // Strip paths, query strings, fragments, and ports
    cleaned = cleaned.split('/')[0];
    cleaned = cleaned.split(':')[0];
    cleaned = cleaned.split('?')[0];
    cleaned = cleaned.split('#')[0];

    return cleaned.trim();
  }

  /**
   * Validates if the normalized domain matches standard domain format.
   */
  public validateDomain(domain: string): boolean {
    const normalized = this.normalizeDomain(domain);
    if (!normalized || normalized.length > 253) {
      return false;
    }
    return DomainPolicyService.DOMAIN_REGEX.test(normalized);
  }

  /**
   * Extracts the normalized domain portion from an email address.
   */
  public extractDomain(email: string): string | null {
    if (!email || typeof email !== 'string') {
      return null;
    }

    const trimmed = email.trim();
    const atIndex = trimmed.lastIndexOf('@');
    if (atIndex === -1 || atIndex === trimmed.length - 1) {
      return null;
    }

    const domainPart = trimmed.slice(atIndex + 1);
    const normalized = this.normalizeDomain(domainPart);
    return this.validateDomain(normalized) ? normalized : null;
  }

  /**
   * Evaluates whether an email belongs to any of the allowed domains.
   */
  public isEmailAllowed(email: string, allowedDomains: string[]): boolean {
    if (!allowedDomains || allowedDomains.length === 0) {
      return false;
    }

    const emailDomain = this.extractDomain(email);
    if (!emailDomain) {
      return false;
    }

    const normalizedAllowed = allowedDomains.map((d) => this.normalizeDomain(d));
    return normalizedAllowed.includes(emailDomain);
  }
}

export const domainPolicyService = new DomainPolicyService();

