import rss from '@astrojs/rss';
import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';
import { SITE } from '../config/site';
import { getPostUrl, sortPosts } from '../utils/posts';

export const GET: APIRoute = async (context) => {
  const posts = sortPosts(await getCollection('posts'));

  return rss({
    title: 'title' in SITE ? String(SITE.title) : SITE.handle,
    description: SITE.description.en,
    site: context.site ?? SITE.url,
    items: posts.map((post) => ({
      title: post.data.title,
      pubDate: post.data.pubDate,
      description: post.data.description,
      link: getPostUrl(post),
      categories: post.data.tags,
    })),
  });
};
