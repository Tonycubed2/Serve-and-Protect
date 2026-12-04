/* Lookalike check for credential pages. Keep this aligned with PhishingGuard.cs. */
(function (root) {
  const multiPart = new Set([
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.nz", "org.nz",
    "co.jp", "or.jp", "ne.jp",
    "com.br", "com.mx", "co.za", "com.tr", "com.ar",
    "co.in", "com.cn", "com.tw", "com.sg", "com.hk", "co.kr",
    "com.pl", "com.ua"
  ]);

  const homoglyphs = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u04bb": "h", "\u04cf": "l", "\u0501": "d", "\u051b": "q", "\u051d": "w",
    "\u043a": "k", "\u043c": "m", "\u043d": "n", "\u0442": "t", "\u0454": "e",
    "\u0432": "b", "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "0": "o", "1": "l",
    "\u0131": "i"
  };

  function canonical(value) {
    return value.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase();
  }

  function fold(value) {
    const base = canonical(value);
    let out = "";
    for (const ch of base) out += homoglyphs[ch] || ch;
    return out;
  }

  function foldRn(value) {
    return fold(value).replace(/rn/g, "m");
  }

  function levenshtein(left, right) {
    const prev = new Array(right.length + 1);
    const curr = new Array(right.length + 1);
    for (let column = 0; column <= right.length; column++) prev[column] = column;
    for (let row = 1; row <= left.length; row++) {
      curr[0] = row;
      for (let column = 1; column <= right.length; column++) {
        const cost = left[row - 1] === right[column - 1] ? 0 : 1;
        curr[column] = Math.min(curr[column - 1] + 1, prev[column] + 1, prev[column - 1] + cost);
      }
      for (let column = 0; column <= right.length; column++) prev[column] = curr[column];
    }
    return prev[right.length];
  }

  function registrable(labels) {
    if (labels.length <= 2) return labels.join(".");
    const lastTwo = labels[labels.length - 2] + "." + labels[labels.length - 1];
    if (multiPart.has(lastTwo) && labels.length >= 3)
      return labels[labels.length - 3] + "." + lastTwo;
    return lastTwo;
  }

  function prepare(rules) {
    const official = new Set();
    const owners = new Map();
    const domains = [];
    for (const brand of rules.brands) {
      brand.token = fold(brand.token);
      brand.domains = brand.domains.map((domain) => {
        const folded = fold(domain.trim().replace(/\.+$/, ""));
        official.add(folded);
        owners.set(folded, brand);
        domains.push({ brand, labels: folded.split(".").filter(Boolean), domain: folded });
        return folded;
      });
    }
    const hosting = (rules.hostingSuffixes || []).map((item) => fold(item));
    return { rules, official, owners, domains, hosting };
  }

  function isHosting(labels, index, hosting) {
    const suffix = labels.slice(index).join(".");
    return hosting.some((item) => item === suffix);
  }

  function partsOf(label) {
    const parts = [label];
    for (const part of label.split(/[-_]/)) {
      if (part && part !== label) parts.push(part);
    }
    return parts;
  }

  function matchingBrand(labels, model, owning) {
    for (let index = 0; index < labels.length; index++) {
      if (isHosting(labels, index, model.hosting)) continue;
      for (const part of partsOf(labels[index])) {
        for (const brand of model.rules.brands) {
          if (owning && brand === owning) continue;
          if (part === brand.token) return brand;
        }
      }
      const label = labels[index];
      for (const brand of model.rules.brands) {
        if (owning && brand === owning) continue;
        const token = brand.token;
        if (token.length >= model.rules.tokenSubstringMinLength
          && label.includes(token)
          && label !== token
          && label.length <= token.length + model.rules.tokenSubstringExtra) {
          return brand;
        }
        if (token.length >= 5 && label.length >= 5 && Math.abs(label.length - token.length) <= 2 && levenshtein(label, token) === 1)
          return brand;
      }
    }
    return null;
  }

  function containsSequence(hostLabels, brandLabels) {
    if (!brandLabels.length || brandLabels.length > hostLabels.length) return false;
    for (let start = 0; start <= hostLabels.length - brandLabels.length; start++) {
      let match = true;
      for (let offset = 0; offset < brandLabels.length; offset++) {
        if (hostLabels[start + offset] !== brandLabels[offset]) {
          match = false;
          break;
        }
      }
      if (match) return true;
    }
    return false;
  }

  function isIp(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host.split(".").map(Number);
    return null;
  }

  function isPrivateIp(parts) {
    if (!parts) return false;
    if (parts[0] === 10 || parts[0] === 127) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    return false;
  }

  function isPrivateV6(host) {
    const text = host.toLowerCase();
    return text === "::1" || text.startsWith("fe80:") || text.startsWith("fc") || text.startsWith("fd");
  }

  function block(host, brand, reason) {
    return { block: true, reason, host, matchedBrand: brand ? brand.name : null };
  }

  function evaluateCredentialUrl(url, rules) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      return { block: false, reason: "The address could not be parsed, so it was not blocked.", host: "", matchedBrand: null };
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:")
      return { block: false, reason: "Only web addresses are checked.", host: parsed.hostname, matchedBrand: null };
    if (parsed.username || parsed.password)
      return block(parsed.hostname, null, "This address hides the real site behind text before an @ sign.");

    let host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!host)
      return { block: false, reason: "The address has no host.", host: "", matchedBrand: null };
    if (/^\d+$/.test(host))
      return block(host, null, "This sign-in page uses a numeric address instead of a company domain.");

    const ipv4 = isIp(host);
    if (ipv4 || host.includes(":")) {
      if ((ipv4 && isPrivateIp(ipv4)) || (!ipv4 && isPrivateV6(host)))
        return { block: false, reason: "Private or local address.", host, matchedBrand: null };
      return block(host, null, "This sign-in page is hosted on a public IP address, not a company domain.");
    }

    const model = prepare(rules);
    const canonicalLabels = canonical(host).split(".").filter(Boolean);
    const foldedLabels = fold(host).split(".").filter(Boolean);
    const canonicalRegistrable = registrable(canonicalLabels);
    const foldedRegistrable = registrable(foldedLabels);

    if (model.official.has(canonicalRegistrable)) {
      const owner = model.owners.get(canonicalRegistrable);
      const leftCount = Math.max(0, foldedLabels.length - canonicalRegistrable.split(".").length);
      const other = matchingBrand(foldedLabels.slice(0, leftCount), model, owner);
      if (!other)
        return { block: false, reason: "Allowed. " + canonicalRegistrable + " is an official " + owner.name + " domain.", host, matchedBrand: owner.name };
      return block(host, other, host + " puts " + other.name + " in front of an unrelated domain.");
    }

    if (model.official.has(foldedRegistrable) && foldedRegistrable !== canonicalRegistrable) {
      const brand = model.owners.get(foldedRegistrable);
      return block(host, brand, host + " imitates " + brand.name + " (" + foldedRegistrable + ") after lookalike characters are folded.");
    }

    for (const entry of model.domains) {
      if (foldedRegistrable === entry.domain)
        return block(host, entry.brand, host + " imitates " + entry.brand.name + ".");
      if (foldRn(foldedRegistrable) === entry.domain)
        return block(host, entry.brand, host + " imitates " + entry.brand.name + " using lookalike letters.");
      if (containsSequence(foldedLabels, entry.labels))
        return block(host, entry.brand, host + " contains " + entry.domain + " but is not that site.");
    }

    for (const entry of model.domains) {
      const dot = entry.domain.indexOf(".");
      const firstLabelLength = dot > 0 ? dot : entry.domain.length;
      if (firstLabelLength < model.rules.minDistanceLabelLength) continue;
      const distance = levenshtein(foldedRegistrable, entry.domain);
      if (distance <= 0) continue;
      const limit = entry.domain.length >= model.rules.longDomainLength ? model.rules.maxDistanceLong : model.rules.maxDistanceShort;
      if (distance <= limit)
        return block(host, entry.brand, host + " is " + distance + " character edit(s) from " + entry.brand.name + " (" + entry.domain + ").");
    }

    const tokenBrand = matchingBrand(foldedLabels, model, null);
    if (tokenBrand)
      return block(host, tokenBrand, host + " uses the " + tokenBrand.name + " name but is not an official " + tokenBrand.name + " domain.");

    return { block: false, reason: "This domain is not a lookalike of a protected brand.", host, matchedBrand: null };
  }

  root.evaluateCredentialUrl = evaluateCredentialUrl;
})(typeof globalThis !== "undefined" ? globalThis : this);
