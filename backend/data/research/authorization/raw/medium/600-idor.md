---
title: $600 IDOR
subtitle: This write-up is about how I found an IDOR that allowed me to download private content
tags:
- Idor
- Bug Bounty
- Bug Bounty Tips
- Bug Bounty Writeup
- Vulnerability
published: '2026-07-01'
free: true
freedium_url: https://freedium-mirror.cfd/https://medium.com/@rajveer_0101/600-idor-1100d7aabb62
source_url: https://medium.com/@rajveer_0101/600-idor-1100d7aabb62
---

# $600 IDOR

*This write-up is about how I found an IDOR that allowed me to download private content*

*Published Jul 01, 2026 · Free: Yes*

Some details have been changed to maintain confidentiality

As always, I started by testing the target manually and understanding the application's behavior and restrictions.

### The Discovery

The application allows users to publish their 3D models and choose the visibility as either **public** or **private**.

I created a model with **public** visibility and captured the endpoint used to fetch its details

Next, I changed the visibility to **private** and tested the same API endpoint again. As expected, it returned an error

At this point, I started interacting with every other endpoint that could potentially leak the model's data. While testing, I found that the **download** endpoint still worked

Now I only needed the model's UUID to download any private 3D model.

Obviously, the UUID was non-guessable.

### Finding the UUID

I explored other sections of the application and searched for the model's name using the search bar

There were no results on the UI, so I inspected the API response and…

<picture>
  <source media="(max-width: 768px)" srcset="/img/medium/700/0*xm03zHLdDS8Bn1h9.gif 1x">
  <source media="(min-width: 769px)" srcset="/img/medium/2000/0*xm03zHLdDS8Bn1h9.gif 1x">
  <img src="/img/medium/700/0*xm03zHLdDS8Bn1h9.gif" alt="None" width="250" height="280" loading="lazy" data-zoom-src="/img/medium/4000/0*xm03zHLdDS8Bn1h9.gif" class="prose-image"/>
</picture>

I found the UUID

Now I could download private 3D models, but the request required one additional parameter: `file_id`, which is used to track changes made to the model

Whenever a model is modified, its `file_id` changes.

The first thing I tried was brute-forcing the `file_id` It was only four digits long, and there was no rate limiting in place

With both the UUID and `file_id`, I was able to download private 3D models, making this a high-impact vulnerability

I reported the issue through the bug bounty program and received a reward