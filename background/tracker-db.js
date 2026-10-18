/**
 * Tutka — Yksityisyys- ja Seurantavahti
 * Core Tracker Intelligence, Cookie & Storage Classification, Extension Risk & Privacy Scoring
 */

export const CATEGORY_LABELS_FI = {
  advertising: 'Mainosverkko',
  analytics: 'Analytiikka',
  social: 'Sosiaalinen media',
  session_replay: 'Istuntotallennus',
  fingerprinting: 'Sormenjälkiseuranta',
  tag_manager: 'Tagien hallinta',
  telemetry: 'Telemetria',
  marketing: 'Markkinointi'
};

/**
 * Extensive domain intelligence map (210+ tracker domains).
 * Each entry has: { company, category, categoryFi, risk }
 */
export const KNOWN_TRACKERS = {
  // Google Ecosystem
  'google-analytics.com': { company: 'Google LLC', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'ssl.google-analytics.com': { company: 'Google LLC', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'analytics.google.com': { company: 'Google LLC', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'googletagmanager.com': { company: 'Google LLC', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'medium' },
  'googletagservices.com': { company: 'Google LLC', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'doubleclick.net': { company: 'Google LLC (DoubleClick)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'googlesyndication.com': { company: 'Google LLC (AdSense)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'googleadservices.com': { company: 'Google LLC (Ads)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'adservice.google.com': { company: 'Google LLC (Ads)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'adservice.google.fi': { company: 'Google LLC (Ads)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'pagead2.googlesyndication.com': { company: 'Google LLC (AdSense)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'fundingchoicesmessages.google.com': { company: 'Google LLC', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  '2mdn.net': { company: 'Google LLC (DoubleClick)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'app-measurement.com': { company: 'Google Firebase', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },

  // Meta / Facebook
  'connect.facebook.net': { company: 'Meta Platforms', category: 'social', categoryFi: 'Sosiaalinen media', risk: 'high' },
  'facebook.net': { company: 'Meta Platforms', category: 'social', categoryFi: 'Sosiaalinen media', risk: 'high' },
  'pixel.facebook.com': { company: 'Meta Platforms', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'an.facebook.com': { company: 'Meta Platforms (Audience Network)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'graph.facebook.com': { company: 'Meta Platforms', category: 'social', categoryFi: 'Sosiaalinen media', risk: 'medium' },

  // TikTok / ByteDance
  'analytics.tiktok.com': { company: 'TikTok (ByteDance)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'ads.tiktok.com': { company: 'TikTok (ByteDance)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'byteoversea.com': { company: 'TikTok (ByteDance)', category: 'analytics', categoryFi: 'Analytiikka', risk: 'high' },
  'ibytedtos.com': { company: 'TikTok (ByteDance)', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },

  // Microsoft / Bing / LinkedIn
  'bat.bing.com': { company: 'Microsoft Corp (Bing Ads)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'clarity.ms': { company: 'Microsoft Corp (Clarity)', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'c.bing.com': { company: 'Microsoft Corp', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  'c.msn.com': { company: 'Microsoft Corp', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  'snap.licdn.com': { company: 'LinkedIn (Microsoft)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'px.ads.linkedin.com': { company: 'LinkedIn (Microsoft)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'dc.ads.linkedin.com': { company: 'LinkedIn (Microsoft)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },

  // X (Twitter), Pinterest, Snapchat, Reddit
  'ads-twitter.com': { company: 'X Corp (Twitter)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'static.ads-twitter.com': { company: 'X Corp (Twitter)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'analytics.twitter.com': { company: 'X Corp (Twitter)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  't.co': { company: 'X Corp (Twitter)', category: 'social', categoryFi: 'Sosiaalinen media', risk: 'medium' },
  'ct.pinterest.com': { company: 'Pinterest Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'trk.pinterest.com': { company: 'Pinterest Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'sc-static.net': { company: 'Snap Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'tr.snapchat.com': { company: 'Snap Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'alb.reddit.com': { company: 'Reddit Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  'redditstatic.com': { company: 'Reddit Inc.', category: 'social', categoryFi: 'Sosiaalinen media', risk: 'low' },
  'events.redditmedia.com': { company: 'Reddit Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },

  // Session Replay & Heatmap Trackers
  'hotjar.com': { company: 'Hotjar (Contentsquare)', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'static.hotjar.com': { company: 'Hotjar (Contentsquare)', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'script.hotjar.com': { company: 'Hotjar (Contentsquare)', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'vars.hotjar.com': { company: 'Hotjar (Contentsquare)', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'hotjar.io': { company: 'Hotjar (Contentsquare)', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'fullstory.com': { company: 'FullStory Inc.', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'rs.fullstory.com': { company: 'FullStory Inc.', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'logrocket.io': { company: 'LogRocket Inc.', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'lr-ingest.io': { company: 'LogRocket Inc.', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'cdn.lr-ingest.io': { company: 'LogRocket Inc.', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'mouseflow.com': { company: 'Mouseflow', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'luckyorange.com': { company: 'Lucky Orange', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'smartlook.com': { company: 'Smartlook', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'crazyegg.com': { company: 'Crazy Egg', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'contentsquare.net': { company: 'Contentsquare', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'inspectlet.com': { company: 'Inspectlet', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'quantummetric.com': { company: 'Quantum Metric', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'decibelinsight.net': { company: 'Medallia (Decibel)', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'glassboxdigital.io': { company: 'Glassbox', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },

  // Product Analytics & CDPs
  'heapanalytics.com': { company: 'Heap Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'cdn.heapanalytics.com': { company: 'Heap Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'mixpanel.com': { company: 'Mixpanel Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'cdn.mxpnl.com': { company: 'Mixpanel Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'api-js.mixpanel.com': { company: 'Mixpanel Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'amplitude.com': { company: 'Amplitude Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'api.amplitude.com': { company: 'Amplitude Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'cdn.amplitude.com': { company: 'Amplitude Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'segment.io': { company: 'Twilio Segment', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'segment.com': { company: 'Twilio Segment', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'cdn.segment.com': { company: 'Twilio Segment', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'api.segment.io': { company: 'Twilio Segment', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'posthog.com': { company: 'PostHog Inc.', category: 'analytics', categoryFi: 'Analytiikka', risk: 'low' },
  'pendo.io': { company: 'Pendo.io', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'mparticle.com': { company: 'mParticle', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'snowplowanalytics.com': { company: 'Snowplow', category: 'analytics', categoryFi: 'Analytiikka', risk: 'low' },
  'matomo.cloud': { company: 'Matomo', category: 'analytics', categoryFi: 'Analytiikka', risk: 'low' },
  'piwik.pro': { company: 'Piwik PRO', category: 'analytics', categoryFi: 'Analytiikka', risk: 'low' },
  'plausible.io': { company: 'Plausible Analytics', category: 'analytics', categoryFi: 'Analytiikka', risk: 'low' },
  'chartbeat.com': { company: 'Chartbeat', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'static.chartbeat.com': { company: 'Chartbeat', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'ping.chartbeat.net': { company: 'Chartbeat', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'parsely.com': { company: 'Parse.ly (Automattic)', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'permutive.com': { company: 'Permutive', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'tealiumiq.com': { company: 'Tealium', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'medium' },
  'tiqcdn.com': { company: 'Tealium', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'medium' },

  // Marketing Automation, CRM & A/B Testing
  'hubspot.com': { company: 'HubSpot Inc.', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'hs-analytics.net': { company: 'HubSpot Inc.', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'hs-scripts.com': { company: 'HubSpot Inc.', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'medium' },
  'hsadspixel.net': { company: 'HubSpot Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'hscollectedforms.net': { company: 'HubSpot Inc.', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'pardot.com': { company: 'Salesforce Pardot', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'pi.pardot.com': { company: 'Salesforce Pardot', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'marketo.com': { company: 'Adobe Marketo', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'mktoresp.com': { company: 'Adobe Marketo', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'marketo.net': { company: 'Adobe Marketo', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'munchkin.marketo.net': { company: 'Adobe Marketo', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'klaviyo.com': { company: 'Klaviyo', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'static.klaviyo.com': { company: 'Klaviyo', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'braze.com': { company: 'Braze Inc.', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'trackcmp.net': { company: 'ActiveCampaign', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'sail-horizon.com': { company: 'Sailthru', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'optimizely.com': { company: 'Optimizely', category: 'analytics', categoryFi: 'Analytiikka', risk: 'low' },
  'visualwebsiteoptimizer.com': { company: 'VWO', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'abtasty.com': { company: 'AB Tasty', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'dynamicyield.com': { company: 'Dynamic Yield', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'kameleoon.eu': { company: 'Kameleoon', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },

  // AdTech, RTB, SSPs, DSPs & Data Brokers
  'criteo.com': { company: 'Criteo SA', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'criteo.net': { company: 'Criteo SA', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'gum.criteo.com': { company: 'Criteo SA', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'taboola.com': { company: 'Taboola Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'trc.taboola.com': { company: 'Taboola Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'cdn.taboola.com': { company: 'Taboola Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'outbrain.com': { company: 'Outbrain Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'widgets.outbrain.com': { company: 'Outbrain Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'zemanta.com': { company: 'Outbrain (Zemanta)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'mgid.com': { company: 'MGID Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'revcontent.com': { company: 'Revcontent', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'adroll.com': { company: 'NextRoll (AdRoll)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'd.adroll.com': { company: 'NextRoll (AdRoll)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  's.adroll.com': { company: 'NextRoll (AdRoll)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'adsrvr.org': { company: 'The Trade Desk', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'match.adsrvr.org': { company: 'The Trade Desk', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'js.adsrvr.org': { company: 'The Trade Desk', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'pubmatic.com': { company: 'PubMatic Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'ads.pubmatic.com': { company: 'PubMatic Inc.', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'rubiconproject.com': { company: 'Magnite (Rubicon Project)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'fastlane.rubiconproject.com': { company: 'Magnite (Rubicon Project)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'openx.net': { company: 'OpenX Technologies', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'u.openx.net': { company: 'OpenX Technologies', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'adnxs.com': { company: 'Xandr (Microsoft / AppNexus)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'ib.adnxs.com': { company: 'Xandr (Microsoft / AppNexus)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'indexexchange.com': { company: 'Index Exchange', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'casalemedia.com': { company: 'Index Exchange', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'smartadserver.com': { company: 'Equativ (SmartAdServer)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'smartclip.net': { company: 'smartclip Europe', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'amazon-adsystem.com': { company: 'Amazon Advertising', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'aax.amazon-adsystem.com': { company: 'Amazon Advertising', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'c.amazon-adsystem.com': { company: 'Amazon Advertising', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'teads.tv': { company: 'Teads', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'sovrn.com': { company: 'Sovrn Holdings', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'lijit.com': { company: 'Sovrn Holdings', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  '3lift.com': { company: 'TripleLift', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'triplelift.com': { company: 'TripleLift', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  '33across.com': { company: '33Across', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'gumgum.com': { company: 'GumGum', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'sharethrough.com': { company: 'Sharethrough', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'yieldmo.com': { company: 'Yieldmo', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'bidswitch.net': { company: 'IPONWEB (BidSwitch)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'lotame.com': { company: 'Lotame Solutions', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'crwdcntrl.net': { company: 'Lotame Solutions', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'rlcdn.com': { company: 'LiveRamp', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'pippio.com': { company: 'LiveRamp (Pippio)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'tapad.com': { company: 'Tapad (Experian)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'agkn.com': { company: 'TransUnion (Neustar)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'bluekai.com': { company: 'Oracle BlueKai', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'bkrtx.com': { company: 'Oracle BlueKai', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'exelator.com': { company: 'Nielsen (eXelate)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'eyeota.net': { company: 'Eyeota (Dun & Bradstreet)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'zeotap.com': { company: 'Zeotap GmbH', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'mathtag.com': { company: 'MediaMath', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'mediamath.com': { company: 'MediaMath', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'mookie1.com': { company: 'Xaxis (GroupM)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'turn.com': { company: 'Amobee (Turn)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'id5-sync.com': { company: 'ID5 Identity Cloud', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'eu-1-id5-sync.com': { company: 'ID5 Identity Cloud', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'liadm.com': { company: 'LiveIntent', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'intentiq.com': { company: 'Intent IQ', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'krxd.net': { company: 'Salesforce DMP (Krux)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'demdex.net': { company: 'Adobe Audience Manager', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'omtrdc.net': { company: 'Adobe Analytics', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  '2o7.net': { company: 'Adobe Analytics (Omniture)', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'adobedtm.com': { company: 'Adobe Launch', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'medium' },
  'everesttech.net': { company: 'Adobe Advertising Cloud', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'addthis.com': { company: 'Oracle AddThis', category: 'social', categoryFi: 'Sosiaalinen media', risk: 'high' },
  'sharethis.com': { company: 'ShareThis', category: 'social', categoryFi: 'Sosiaalinen media', risk: 'high' },

  // Consent Management (CMP) & Identity Telemetry
  'cookiebot.com': { company: 'Usercentrics (Cookiebot)', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'low' },
  'onetrust.com': { company: 'OneTrust LLC', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'low' },
  'cookielaw.org': { company: 'OneTrust (CookieLaw)', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'low' },
  'trustarc.com': { company: 'TrustArc', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'low' },
  'quantcast.mgr.consensu.org': { company: 'Quantcast Choice CMP', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'medium' },
  'usercentrics.eu': { company: 'Usercentrics GmbH', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'low' },
  'didomi.io': { company: 'Didomi', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'low' },

  // Audience Measurement
  'scorecardresearch.com': { company: 'Comscore (ScorecardResearch)', category: 'analytics', categoryFi: 'Analytiikka', risk: 'high' },
  'sb.scorecardresearch.com': { company: 'Comscore (ScorecardResearch)', category: 'analytics', categoryFi: 'Analytiikka', risk: 'high' },
  'quantserve.com': { company: 'Quantcast', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'quantcount.com': { company: 'Quantcast', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'imrworldwide.com': { company: 'Nielsen', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },

  // Telemetry, Crash Reporting & RUM
  'nr-data.net': { company: 'New Relic', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },
  'newrelic.com': { company: 'New Relic', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },
  'js-agent.newrelic.com': { company: 'New Relic', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },
  'sentry.io': { company: 'Functional Software (Sentry)', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },
  'browser.sentry-cdn.com': { company: 'Functional Software (Sentry)', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },
  'datadoghq-browser-agent.com': { company: 'Datadog Inc.', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },
  'browser-intake-datadoghq.com': { company: 'Datadog Inc.', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },
  'datadoghq.eu': { company: 'Datadog Inc.', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },
  'bugsnag.com': { company: 'SmartBear (Bugsnag)', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },

  // Fingerprinting, Fraud Detection & Mobile Attribution
  'fpjs.io': { company: 'FingerprintJS Inc.', category: 'fingerprinting', categoryFi: 'Sormenjälkiseuranta', risk: 'high' },
  'api.fpjs.io': { company: 'FingerprintJS Inc.', category: 'fingerprinting', categoryFi: 'Sormenjälkiseuranta', risk: 'high' },
  'fpnpmcdn.net': { company: 'FingerprintJS Inc.', category: 'fingerprinting', categoryFi: 'Sormenjälkiseuranta', risk: 'high' },
  'openfpcdn.io': { company: 'FingerprintJS Inc.', category: 'fingerprinting', categoryFi: 'Sormenjälkiseuranta', risk: 'high' },
  'online-metrix.net': { company: 'LexisNexis ThreatMetrix', category: 'fingerprinting', categoryFi: 'Sormenjälkiseuranta', risk: 'high' },
  'iesnare.com': { company: 'TransUnion (iovation)', category: 'fingerprinting', categoryFi: 'Sormenjälkiseuranta', risk: 'high' },
  'appsflyer.com': { company: 'AppsFlyer', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'adjust.com': { company: 'Adjust GmbH', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'kochava.com': { company: 'Kochava', category: 'marketing', categoryFi: 'Markkinointi', risk: 'high' },
  'singular.net': { company: 'Singular', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'branch.io': { company: 'Branch Metrics', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'app.link': { company: 'Branch Metrics', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },

  // Messaging, Push & Support Trackers
  'onesignal.com': { company: 'OneSignal', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'cdn.onesignal.com': { company: 'OneSignal', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'cleverpush.com': { company: 'CleverPush GmbH', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'pushwoosh.com': { company: 'Pushwoosh', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'wonderpush.com': { company: 'WonderPush', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'intercom.io': { company: 'Intercom Inc.', category: 'marketing', categoryFi: 'Markkinointi', risk: 'low' },
  'widget.intercom.io': { company: 'Intercom Inc.', category: 'marketing', categoryFi: 'Markkinointi', risk: 'low' },
  'intercomcdn.com': { company: 'Intercom Inc.', category: 'marketing', categoryFi: 'Markkinointi', risk: 'low' },
  'drift.com': { company: 'Salesloft (Drift)', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'js.driftt.com': { company: 'Salesloft (Drift)', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'zdassets.com': { company: 'Zendesk', category: 'telemetry', categoryFi: 'Telemetria', risk: 'low' },
  'crisp.chat': { company: 'Crisp IM', category: 'marketing', categoryFi: 'Markkinointi', risk: 'low' },

  // International Trackers (Yandex, Baidu)
  'mc.yandex.ru': { company: 'Yandex Metrica', category: 'session_replay', categoryFi: 'Istuntotallennus', risk: 'high' },
  'hm.baidu.com': { company: 'Baidu Analytics', category: 'analytics', categoryFi: 'Analytiikka', risk: 'high' },

  // Nordic & Finnish Ad / Analytics Ecosystem
  'adform.net': { company: 'Adform A/S', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'track.adform.net': { company: 'Adform A/S', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  's2.adform.net': { company: 'Adform A/S', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'datalog.sanoma.fi': { company: 'Sanoma Media Finland', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'sanoma.fi': { company: 'Sanoma Media Finland', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  'almamedia.fi': { company: 'Alma Media Oyj', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  'enreach.fi': { company: 'Enreach (AudienceProject)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'audienceproject.com': { company: 'AudienceProject', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'leiki.com': { company: 'DoubleVerify (Leiki)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  'doubleverify.com': { company: 'DoubleVerify', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  'adsafeprotected.com': { company: 'Integral Ad Science (IAS)', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  'cxense.com': { company: 'Piano Software (Cxense)', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'cdn.cxense.com': { company: 'Piano Software (Cxense)', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'piano.io': { company: 'Piano Software', category: 'analytics', categoryFi: 'Analytiikka', risk: 'medium' },
  'tinypass.com': { company: 'Piano Software', category: 'marketing', categoryFi: 'Markkinointi', risk: 'low' },
  'strossle.com': { company: 'Strossle International', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'assets.strossle.com': { company: 'Strossle International', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'readpeak.com': { company: 'Readpeak Oy', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'app.readpeak.com': { company: 'Readpeak Oy', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' },
  'frosmo.com': { company: 'Frosmo Oy', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'nosto.com': { company: 'Nosto Solutions Oy', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'connect.nosto.com': { company: 'Nosto Solutions Oy', category: 'marketing', categoryFi: 'Markkinointi', risk: 'medium' },
  'gravito.net': { company: 'Gravito Oy', category: 'tag_manager', categoryFi: 'Tagien hallinta', risk: 'medium' },
  'relevant-digital.com': { company: 'Relevant Digital Oy', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'medium' },
  'kiosked.com': { company: 'Kiosked Oy', category: 'advertising', categoryFi: 'Mainosverkko', risk: 'high' }
};

/**
 * Multi-tier protection profiles for Tutka.
 */
export const PROTECTION_PROFILES = {
  standard: {
    id: 'standard',
    labelFi: 'Peruskäyttö',
    descriptionFi: 'Estää tunnetut verkkoseuraimet ja suojaa perussormenjäljeltä rikkomatta sivustoja.'
  },
  strict: {
    id: 'strict',
    labelFi: 'Tiukka suojaus',
    descriptionFi: 'Estää seuraimet, siivoaa URL-seurantaparametrit ja lisää sormenjälkikohinan (Canvas/WebGL/Audio).'
  },
  max: {
    id: 'max',
    labelFi: 'Maksimaalinen suojaus',
    descriptionFi: 'Tiukin suojaus: estää lisäksi WebRTC IP-vuodot, taustamajakat (Beacon) ja laitteistoprofiloinnin.'
  }
};

/**
 * Known URL click-ID and campaign tracking parameters mapped to their Finnish provider description.
 */
export const URL_TRACKING_PARAMS = {
  utm_source: 'UTM-kampanjalähde (Google / Markkinointi)',
  utm_medium: 'UTM-markkinointikanava',
  utm_campaign: 'UTM-kampanjatunniste',
  utm_term: 'UTM-hakusanaseuranta',
  utm_content: 'UTM-sisältövarianssi',
  utm_id: 'UTM-kampanjan ID',
  utm_source_platform: 'UTM-alustaseuranta',
  fbclid: 'Meta / Facebook Click ID',
  gclid: 'Google Ads Click ID',
  dclid: 'Google Display & DoubleClick ID',
  gbraid: 'Google Ads iOS App-to-Web Click ID',
  wbraid: 'Google Ads Web-to-App Click ID',
  msclkid: 'Microsoft / Bing Ads Click ID',
  ttclid: 'TikTok Ads Click ID',
  twclid: 'X (Twitter) Ads Click ID',
  li_fat_id: 'LinkedIn Ads Click ID',
  mc_cid: 'Mailchimp-kampanjatunniste',
  mc_eid: 'Mailchimp-tilaajatunniste',
  yclid: 'Yandex Direct Click ID',
  _hsenc: 'HubSpot-sähköpostiseuranta',
  _hsmi: 'HubSpot-viestiseurantatunniste',
  hsCtaTracking: 'HubSpot CTA-klikkausseuranta',
  igshid: 'Instagram-jakotunniste (Meta)',
  vero_id: 'Vero-sähköpostimarkkinointi ID',
  oly_enc_id: 'Omeda-kävijätunniste',
  oly_anon_id: 'Omeda-anonyymitunniste',
  rb_clickid: 'Russian / VK Ads Click ID',
  s_kwcid: 'Adobe Analytics avainsanaseuranta',
  mkt_tok: 'Adobe Marketo -seurantapoletti',
  _gl: 'Google Cross-Domain Linker',
  _ga: 'Google Analytics Cross-Domain ID',
  scid: 'Snapchat Ads Click ID',
  SCCID: 'Snapchat Campaign Click ID',
  ef_id: 'Adobe Advertising Cloud Click ID',
  Matomo_campaign: 'Matomo-kampanjaseuranta',
  pk_campaign: 'Matomo / Piwik -kampanjatunniste',
  pk_kwd: 'Matomo / Piwik -avainsana',
  pk_source: 'Matomo / Piwik -lähde',
  mtm_campaign: 'Matomo-kampanjaseuranta'
};

/**
 * Inspects a URL string for known tracking query parameters and returns a cleaned URL
 * along with metadata for all stripped parameters.
 */
export function extractTrackingParamsFromUrl(urlString) {
  if (!urlString || typeof urlString !== 'string') {
    return { hasTrackingParams: false, cleanedUrl: urlString || '', strippedParams: [] };
  }
  try {
    const url = new URL(urlString);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return { hasTrackingParams: false, cleanedUrl: urlString, strippedParams: [] };
    }
    const strippedParams = [];
    const keysToDelete = [];

    for (const [key, value] of url.searchParams.entries()) {
      const lowerKey = key.toLowerCase();
      let trackerName = URL_TRACKING_PARAMS[key] || URL_TRACKING_PARAMS[lowerKey] || '';
      if (!trackerName) {
        if (lowerKey.startsWith('utm_')) {
          trackerName = 'UTM-kampanjaseuranta';
        } else if (lowerKey.startsWith('pk_') || lowerKey.startsWith('mtm_')) {
          trackerName = 'Matomo / Piwik -kampanjaseuranta';
        } else if (lowerKey.startsWith('hsa_')) {
          trackerName = 'HubSpot Ads -kampanjaseuranta';
        }
      }
      if (trackerName) {
        keysToDelete.push(key);
        strippedParams.push({
          name: key,
          value: String(value || '').slice(0, 120),
          trackerName,
          categoryFi: 'URL-seurantaparametri'
        });
      }
    }

    if (keysToDelete.length === 0) {
      return { hasTrackingParams: false, cleanedUrl: urlString, strippedParams: [] };
    }

    for (const k of keysToDelete) {
      url.searchParams.delete(k);
    }

    return {
      hasTrackingParams: true,
      cleanedUrl: url.toString(),
      strippedParams
    };
  } catch {
    return { hasTrackingParams: false, cleanedUrl: urlString, strippedParams: [] };
  }
}

/**
 * CNAME cloaking / 1st-party disguised tracker subdomain prefixes.
 */
const CNAME_CLOAKING_PREFIXES = [
  'metrics.',
  'track.',
  'tracking.',
  'telemetry.',
  'analytics.',
  'pixel.',
  'collect.',
  'ad.',
  'ads.',
  'stat.',
  'stats.',
  'smetrics.',
  'log.',
  'events.'
];

/**
 * Extracts normalized base domain (eTLD+1 approximation) for 1st-party vs 3rd-party comparison.
 */
export function getBaseDomain(hostname) {
  if (!hostname) return '';
  const clean = String(hostname).toLowerCase().replace(/^\.+|\.+$/g, '');
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const secondLevel = parts[parts.length - 2];
  const topLevel = parts[parts.length - 1];
  // Handle common multi-part ccTLDs like .co.uk, .com.au
  if (secondLevel.length <= 3 && topLevel.length === 2 && ['co', 'com', 'org', 'net', 'gov', 'edu'].includes(secondLevel)) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

/**
 * Checks if two hostnames belong to the same 1st-party site.
 */
export function isSameParty(hostA, hostB) {
  if (!hostA || !hostB) return false;
  const a = String(hostA).toLowerCase().replace(/^\.+/, '');
  const b = String(hostB).toLowerCase().replace(/^\.+/, '');
  if (a === b) return true;
  return getBaseDomain(a) === getBaseDomain(b);
}

/**
 * Matches a request hostname against KNOWN_TRACKERS and CNAME cloaking heuristics.
 * Uses O(1) hash lookups across suffix segments.
 */
export function matchTrackerDomain(hostname, pageHostname = '') {
  if (!hostname) {
    return {
      isTracker: false,
      domain: '',
      matchedRuleDomain: '',
      company: '',
      category: '',
      categoryFi: '',
      risk: 'low',
      cnameCloakingSuspected: false
    };
  }

  const cleanHost = String(hostname).toLowerCase().replace(/^\.+|\.+$/g, '');
  const cleanPage = String(pageHostname).toLowerCase().replace(/^\.+|\.+$/g, '');

  // Avoid flagging 1st-party visits to Finnish media sites (e.g. hs.fi / sanoma.fi / iltalehti.fi) as 3rd-party trackers when visiting them directly
  const sameParty = cleanPage && isSameParty(cleanHost, cleanPage);

  // Check exact hostname and parent domain suffixes in O(1) steps
  const parts = cleanHost.split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const candidate = parts.slice(i).join('.');
    const match = KNOWN_TRACKERS[candidate];
    if (match) {
      // If user is directly on sanoma.fi or almamedia.fi main site, only flag dedicated tracker subdomains like datalog.sanoma.fi
      if (sameParty && (candidate === 'sanoma.fi' || candidate === 'almamedia.fi') && cleanHost === candidate) {
        break;
      }
      return {
        isTracker: true,
        domain: cleanHost,
        matchedRuleDomain: candidate,
        company: match.company,
        category: match.category,
        categoryFi: match.categoryFi || CATEGORY_LABELS_FI[match.category] || 'Verkkoseurain',
        risk: match.risk,
        cnameCloakingSuspected: false
      };
    }
  }

  // Check for CNAME cloaking suspicion on 1st-party subdomains (e.g., metrics.example.com, sstats.example.com)
  if (cleanPage && sameParty && cleanHost !== cleanPage) {
    for (const prefix of CNAME_CLOAKING_PREFIXES) {
      if (cleanHost.startsWith(prefix)) {
        return {
          isTracker: true,
          domain: cleanHost,
          matchedRuleDomain: cleanHost,
          company: '1. osapuolen aliverkkoseurain (CNAME-epäily)',
          category: 'analytics',
          categoryFi: 'Analytiikka (CNAME-epäily)',
          risk: 'medium',
          cnameCloakingSuspected: true
        };
      }
    }
  }

  return {
    isTracker: false,
    domain: cleanHost,
    matchedRuleDomain: '',
    company: '',
    category: '',
    categoryFi: '',
    risk: 'low',
    cnameCloakingSuspected: false
  };
}

/**
 * Known tracking cookie patterns (exact names and prefixes).
 */
export const TRACKING_COOKIE_PATTERNS = [
  // Google Analytics & Ads
  { pattern: /^_ga($|_)/i, trackerName: 'Google Analytics', categoryFi: 'Analytiikkaeväste', risk: 'medium' },
  { pattern: /^_gid$/i, trackerName: 'Google Analytics', categoryFi: 'Analytiikkaeväste', risk: 'medium' },
  { pattern: /^_gat($|_)/i, trackerName: 'Google Analytics', categoryFi: 'Analytiikkaeväste', risk: 'low' },
  { pattern: /^_gcl_(au|aw|dc|gb|gf|ha)/i, trackerName: 'Google Ads Conversion', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^__utm[abczv]$/i, trackerName: 'Google Analytics (Legacy)', categoryFi: 'Analytiikkaeväste', risk: 'medium' },
  { pattern: /^IDE$/i, trackerName: 'Google DoubleClick', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^test_cookie$/i, trackerName: 'Google DoubleClick', categoryFi: 'Mainoseväste', risk: 'medium' },
  { pattern: /^DSID$/i, trackerName: 'Google DoubleClick', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^NID$/i, trackerName: 'Google Ads / Preferences', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^__gads$/i, trackerName: 'Google AdSense', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^__gpi$/i, trackerName: 'Google Publisher Tag', categoryFi: 'Mainoseväste', risk: 'high' },

  // Meta / Facebook
  { pattern: /^_fbp$/i, trackerName: 'Meta Pixel (Facebook)', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^_fbc$/i, trackerName: 'Meta Click ID (Facebook)', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^fr$/i, trackerName: 'Meta Advertising', categoryFi: 'Mainoseväste', risk: 'high' },

  // TikTok
  { pattern: /^_ttp$/i, trackerName: 'TikTok Pixel', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^_tt_enable_cookie$/i, trackerName: 'TikTok Pixel', categoryFi: 'Mainoseväste', risk: 'medium' },
  { pattern: /^ttcsid/i, trackerName: 'TikTok Pixel', categoryFi: 'Mainoseväste', risk: 'high' },

  // Microsoft / Bing / Clarity
  { pattern: /^_uetvid$/i, trackerName: 'Microsoft Bing Ads (UET)', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^_uetsid$/i, trackerName: 'Microsoft Bing Ads (UET)', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^MUID$/i, trackerName: 'Microsoft Advertising ID', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^ANONCHK$/i, trackerName: 'Microsoft Clarity / Bing', categoryFi: 'Istuntotallennus', risk: 'medium' },
  { pattern: /^_clck$/i, trackerName: 'Microsoft Clarity', categoryFi: 'Istuntotallennus', risk: 'high' },
  { pattern: /^_clsk$/i, trackerName: 'Microsoft Clarity', categoryFi: 'Istuntotallennus', risk: 'high' },

  // Hotjar
  { pattern: /^_hj(id|Session|SessionUser|IncludedIn|AbsoluteSession|FirstSeen|TLDTest)/i, trackerName: 'Hotjar', categoryFi: 'Istuntotallennus', risk: 'high' },

  // HubSpot
  { pattern: /^__hstc$/i, trackerName: 'HubSpot Analytics', categoryFi: 'Markkinointieväste', risk: 'medium' },
  { pattern: /^__hssc$/i, trackerName: 'HubSpot Session', categoryFi: 'Markkinointieväste', risk: 'medium' },
  { pattern: /^__hssrc$/i, trackerName: 'HubSpot Session', categoryFi: 'Markkinointieväste', risk: 'medium' },
  { pattern: /^hubspotutk$/i, trackerName: 'HubSpot Visitor ID', categoryFi: 'Markkinointieväste', risk: 'high' },

  // LinkedIn
  { pattern: /^bcookie$/i, trackerName: 'LinkedIn Browser ID', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^li_gc$/i, trackerName: 'LinkedIn Consent', categoryFi: 'Sosiaalinen media', risk: 'low' },
  { pattern: /^lidc$/i, trackerName: 'LinkedIn Routing', categoryFi: 'Sosiaalinen media', risk: 'medium' },
  { pattern: /^UserMatchHistory$/i, trackerName: 'LinkedIn Ads Sync', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^AnalyticsSyncHistory$/i, trackerName: 'LinkedIn Analytics Sync', categoryFi: 'Analytiikkaeväste', risk: 'high' },

  // Pinterest, Snapchat, Twitter/X
  { pattern: /^_pin_unauth$/i, trackerName: 'Pinterest Tag', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^_scid($|_)/i, trackerName: 'Snapchat Pixel', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^personalization_id$/i, trackerName: 'X (Twitter) Ads', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^guest_id(_ads|_marketing)?$/i, trackerName: 'X (Twitter) Tracking', categoryFi: 'Mainoseväste', risk: 'high' },

  // Mixpanel, Amplitude, Segment, Criteo, Adform, Yandex
  { pattern: /^mp_.*_mixpanel$/i, trackerName: 'Mixpanel', categoryFi: 'Analytiikkaeväste', risk: 'medium' },
  { pattern: /^amp_[a-f0-9]+/i, trackerName: 'Amplitude', categoryFi: 'Analytiikkaeväste', risk: 'medium' },
  { pattern: /^ajs_(anonymous_id|user_id|group_id)$/i, trackerName: 'Twilio Segment', categoryFi: 'Analytiikkaeväste', risk: 'medium' },
  { pattern: /^cto_(bundle|bidid|tld_test)$/i, trackerName: 'Criteo Retargeting', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^_ym_(uid|d|isad|visorc)$/i, trackerName: 'Yandex Metrica', categoryFi: 'Istuntotallennus', risk: 'high' },
  { pattern: /^uid$/i, trackerName: 'Adform / Verkkotunniste', categoryFi: 'Mainoseväste', risk: 'high' },
  { pattern: /^(visitor_id|vuid|_vis_opt_)/i, trackerName: 'Kävijäseuranta (VWO / Pardot)', categoryFi: 'Markkinointieväste', risk: 'medium' }
];

/**
 * Classifies a browser cookie as 1st/3rd party and checks if it's a known tracking cookie.
 */
export function classifyCookie(cookie, pageHostname = '') {
  const cookieDomain = String(cookie?.domain || '').toLowerCase().replace(/^\.+/, '');
  const cookieName = String(cookie?.name || '');
  const isThirdParty = Boolean(pageHostname && cookieDomain && !isSameParty(cookieDomain, pageHostname));

  // 1. Check cookie domain against KNOWN_TRACKERS
  const domainMatch = matchTrackerDomain(cookieDomain, pageHostname);
  if (domainMatch.isTracker) {
    return {
      isThirdParty,
      isTracker: true,
      trackerName: domainMatch.company,
      categoryFi: domainMatch.categoryFi || 'Seurantaeväste',
      risk: domainMatch.risk || 'high'
    };
  }

  // 2. Check cookie name against TRACKING_COOKIE_PATTERNS
  for (const item of TRACKING_COOKIE_PATTERNS) {
    if (item.pattern.test(cookieName)) {
      return {
        isThirdParty,
        isTracker: true,
        trackerName: item.trackerName,
        categoryFi: item.categoryFi,
        risk: item.risk
      };
    }
  }

  return {
    isThirdParty,
    isTracker: false,
    trackerName: '',
    categoryFi: isThirdParty ? '3. osapuolen eväste' : '1. osapuolen eväste',
    risk: isThirdParty ? 'medium' : 'low'
  };
}

/**
 * Patterns for localStorage & sessionStorage tracking keys.
 */
const STORAGE_TRACKER_PATTERNS = [
  { pattern: /^(_ga|_gid|_gcl_|_gat|google_experiment)/i, trackerName: 'Google Analytics / Ads', categoryFi: 'Analytiikkatunniste', risk: 'medium' },
  { pattern: /^(_fbp|_fbc|fb_)/i, trackerName: 'Meta Pixel', categoryFi: 'Mainostunniste', risk: 'high' },
  { pattern: /^(amplitude|amp_|AMP_)/i, trackerName: 'Amplitude', categoryFi: 'Analytiikkatunniste', risk: 'medium' },
  { pattern: /^(mp_|mixpanel)/i, trackerName: 'Mixpanel', categoryFi: 'Analytiikkatunniste', risk: 'medium' },
  { pattern: /^(ajs_user|ajs_anonymous|ajs_group|segment)/i, trackerName: 'Twilio Segment', categoryFi: 'Analytiikkatunniste', risk: 'medium' },
  { pattern: /^(_hj|hjActiveViewport)/i, trackerName: 'Hotjar', categoryFi: 'Istuntotallennus', risk: 'high' },
  { pattern: /^(_clck|_clsk|_cltk|clarity)/i, trackerName: 'Microsoft Clarity', categoryFi: 'Istuntotallennus', risk: 'high' },
  { pattern: /^(_uetvid|_uetsid|uet_)/i, trackerName: 'Microsoft Bing Ads', categoryFi: 'Mainostunniste', risk: 'high' },
  { pattern: /^(intercom|intercom-id)/i, trackerName: 'Intercom', categoryFi: 'Markkinointitunniste', risk: 'low' },
  { pattern: /^(__hs|hubspot)/i, trackerName: 'HubSpot', categoryFi: 'Markkinointitunniste', risk: 'medium' },
  { pattern: /^(fpjs|fingerprint|vid_)/i, trackerName: 'FingerprintJS', categoryFi: 'Sormenjälkitunniste', risk: 'high' },
  { pattern: /^(branch_session|branch_)/i, trackerName: 'Branch Metrics', categoryFi: 'Markkinointitunniste', risk: 'medium' },
  { pattern: /^(_ttp|_tt_|ttcsid)/i, trackerName: 'TikTok Pixel', categoryFi: 'Mainostunniste', risk: 'high' },
  { pattern: /^(cto_bundle|cto_bidid|criteo)/i, trackerName: 'Criteo', categoryFi: 'Mainostunniste', risk: 'high' },
  { pattern: /^(gtm|dataLayer)/i, trackerName: 'Google Tag Manager', categoryFi: 'Tagien hallinta', risk: 'low' },
  { pattern: /^(_ym|yandex)/i, trackerName: 'Yandex Metrica', categoryFi: 'Istuntotallennus', risk: 'high' },
  { pattern: /^(fs_uid|fullstory)/i, trackerName: 'FullStory', categoryFi: 'Istuntotallennus', risk: 'high' },
  { pattern: /^(ph_|posthog)/i, trackerName: 'PostHog', categoryFi: 'Analytiikkatunniste', risk: 'low' },
  { pattern: /^(cx_|_cX_)/i, trackerName: 'Piano / Cxense', categoryFi: 'Analytiikkatunniste', risk: 'medium' },
  { pattern: /^(nosto|2c\.cId)/i, trackerName: 'Nosto', categoryFi: 'Markkinointitunniste', risk: 'medium' }
];

/**
 * Classifies a localStorage or sessionStorage key name.
 */
export function classifyStorageKey(key) {
  const cleanKey = String(key || '');
  for (const rule of STORAGE_TRACKER_PATTERNS) {
    if (rule.pattern.test(cleanKey)) {
      return {
        isTracker: true,
        trackerName: rule.trackerName,
        categoryFi: rule.categoryFi,
        risk: rule.risk
      };
    }
  }
  return {
    isTracker: false,
    trackerName: '',
    categoryFi: 'Sivuston tallennus',
    risk: 'low'
  };
}

/**
 * Permission risk weights and Finnish descriptions for Chrome Extension evaluation.
 */
const PERMISSION_RISK_WEIGHTS = {
  debugger: { points: 35, reasonFi: 'Täysi selaimen virheenkorjaus- ja liikenteenlukuoikeus (debugger)' },
  webRequestBlocking: { points: 25, reasonFi: 'Voi siepata ja muokata kaikkea verkkoliikennettä (webRequestBlocking)' },
  proxy: { points: 25, reasonFi: 'Voi ohjata selaimen verkkoliikenteen välityspalvelimen kautta (proxy)' },
  nativeMessaging: { points: 22, reasonFi: 'Voi kommunikoida suoraan tietokoneelle asennettujen ohjelmien kanssa (nativeMessaging)' },
  userScripts: { points: 20, reasonFi: 'Voi ajaa mielivaltaisia käyttäjäskriptejä verkkosivuilla (userScripts)' },
  desktopCapture: { points: 22, reasonFi: 'Voi tallentaa tietokoneen näytön sisältöä (desktopCapture)' },
  tabCapture: { points: 18, reasonFi: 'Voi kaapata välilehden kuva- ja äänisisällön (tabCapture)' },
  pageCapture: { points: 18, reasonFi: 'Voi tallentaa koko verkkosivun sisällön MHTML-muodossa (pageCapture)' },
  cookies: { points: 18, reasonFi: 'Pääsy sivustojen evästeisiin ja istuntotunnisteisiin (cookies)' },
  webRequest: { points: 16, reasonFi: 'Voi tarkkailla selaimen verkkopyyntöjä (webRequest)' },
  clipboardRead: { points: 16, reasonFi: 'Voi lukea leikepöydälle kopioidut salasanat ja tekstit (clipboardRead)' },
  history: { points: 15, reasonFi: 'Voi lukea koko selaushistorian (history)' },
  management: { points: 14, reasonFi: 'Voi hallita ja poistaa käytöstä muita laajennuksia (management)' },
  scripting: { points: 12, reasonFi: 'Voi suorittaa JavaScript-koodia verkkosivuilla (scripting)' },
  declarativeNetRequest: { points: 8, reasonFi: 'Voi suodattaa tai ohjata verkkoliikennettä säännöillä (declarativeNetRequest)' },
  tabs: { points: 10, reasonFi: 'Näkee avoimien välilehtien osoitteet ja otsikot (tabs)' },
  browsingData: { points: 10, reasonFi: 'Voi hallita ja poistaa selaustietoja (browsingData)' },
  privacy: { points: 10, reasonFi: 'Voi muuttaa selaimen tietosuoja-asetuksia (privacy)' },
  bookmarks: { points: 8, reasonFi: 'Voi lukea ja muokata kirjanmerkkejä (bookmarks)' },
  topSites: { points: 6, reasonFi: 'Näkee useimmin vieraillut sivustot (topSites)' }
};

/**
 * Evaluates a `chrome.management.ExtensionInfo` object and computes a 0-100 risk score with Finnish reasons.
 */
export function evaluateExtensionRisk(ext, injectedInCurrentTab = false) {
  const permissions = Array.isArray(ext?.permissions) ? ext.permissions : [];
  const hostPermissions = Array.isArray(ext?.hostPermissions) ? ext.hostPermissions : [];
  const reasonsFi = [];
  let score = 0;

  // 1. Broad Host Permissions check
  const hasAllUrls = hostPermissions.some((h) =>
    h === '<all_urls>' ||
    h === '*://*/*' ||
    h === 'http://*/*' ||
    h === 'https://*/*' ||
    h === '*://*.com/*'
  );

  if (hasAllUrls) {
    score += 30;
    reasonsFi.push('Oikeus lukea ja muokata tietoja kaikilla verkkosivustoilla (<all_urls>)');
  } else if (hostPermissions.length > 5) {
    score += 15;
    reasonsFi.push(`Laajat sivusto-oikeudet (${hostPermissions.length} verkko-osoitetta)`);
  } else if (hostPermissions.length > 0) {
    score += 8;
    reasonsFi.push(`Kohdistetut sivusto-oikeudet (${hostPermissions.length} sivustoa)`);
  }

  // 2. API Permissions check
  for (const perm of permissions) {
    const rule = PERMISSION_RISK_WEIGHTS[perm];
    if (rule) {
      score += rule.points;
      reasonsFi.push(rule.reasonFi);
    }
  }

  // 3. Install type check
  if (ext?.installType === 'development') {
    score += 15;
    reasonsFi.push('Ladatut kehittäjätilassa (pakkaamaton laajennus)');
  } else if (ext?.installType === 'sideload') {
    score += 20;
    reasonsFi.push('Asennettu virallisen Chrome Web Storen ulkopuolelta (sideload)');
  }

  // 4. Active DOM injection in current tab
  if (injectedInCurrentTab) {
    score += 15;
    reasonsFi.unshift('Injektoi parhaillaan skriptejä tai resursseja tälle sivulle');
  }

  const finalScore = Math.max(0, Math.min(100, Math.round(score)));
  let riskLevel = 'Matala';
  if (finalScore >= 75) {
    riskLevel = 'Kriittinen';
  } else if (finalScore >= 50) {
    riskLevel = 'Korkea';
  } else if (finalScore >= 25) {
    riskLevel = 'Kohtalainen';
  }

  if (reasonsFi.length === 0) {
    reasonsFi.push('Ei laajoja tai arkaluonteisia käyttöoikeuksia');
  }

  return {
    riskScore: finalScore,
    riskLevel,
    riskReasonsFi: reasonsFi,
    permissions,
    hostPermissions
  };
}

/**
 * Computes overall privacy score (0-100, 100 = cleanest), letter grade, and Finnish risk label.
 */
export function calculatePrivacyGrade(report = {}) {
  let penalty = 0;

  const trackers = Array.isArray(report.trackers) ? report.trackers : [];
  const cookies = Array.isArray(report.cookies) ? report.cookies : [];
  const fingerprints = Array.isArray(report.fingerprints) ? report.fingerprints : [];
  const dom = report.domTrackers || report.dom || {};
  const storage = report.storage || {};

  // 1. Network trackers penalty (active unblocked trackers hurt more than blocked ones)
  for (const t of trackers) {
    const isBlocked = Boolean(t.blocked);
    const weight = t.risk === 'high' ? 8 : t.risk === 'medium' ? 5 : 3;
    penalty += isBlocked ? Math.ceil(weight * 0.35) : weight;
    if (t.cnameCloakingSuspected) penalty += 6;
    if (t.etagTracking) penalty += 5;
  }

  // 2. Cookies penalty
  const trackingCookies = cookies.filter((c) => c.isTracker).length;
  const thirdPartyCookies = cookies.filter((c) => c.isThirdParty && !c.isTracker).length;
  penalty += Math.min(24, trackingCookies * 3 + thirdPartyCookies * 2);

  // 3. Fingerprinting attempts penalty
  for (const fp of fingerprints) {
    const mitigated = Boolean(fp.blocked);
    penalty += mitigated ? 3 : 9;
  }

  // 4. DOM pixels & hidden iframes
  const pixelCount = Array.isArray(dom.pixels) ? dom.pixels.length : 0;
  const iframeCount = Array.isArray(dom.iframes) ? dom.iframes.length : 0;
  penalty += Math.min(12, pixelCount * 2 + iframeCount * 2);

  // 5. Storage tracking keys
  const localItems = Array.isArray(storage.localStorage) ? storage.localStorage : [];
  const sessionItems = Array.isArray(storage.sessionStorage) ? storage.sessionStorage : [];
  const storageTrackers = [...localItems, ...sessionItems].filter((i) => i && i.isTracker).length;
  penalty += Math.min(12, storageTrackers * 2);

  const score = Math.max(0, Math.min(100, Math.round(100 - penalty)));

  let grade = 'A+';
  if (score >= 95) grade = 'A+';
  else if (score >= 85) grade = 'A';
  else if (score >= 70) grade = 'B';
  else if (score >= 55) grade = 'C';
  else if (score >= 40) grade = 'D';
  else grade = 'F';

  let riskLevel = 'Matala';
  if (score >= 85) riskLevel = 'Matala';
  else if (score >= 65) riskLevel = 'Kohtalainen';
  else if (score >= 40) riskLevel = 'Korkea';
  else riskLevel = 'Kriittinen';

  return { score, grade, riskLevel };
}
