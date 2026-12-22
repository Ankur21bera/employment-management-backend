export const isAnnouncementVisible = (announcement) => {
  const now = new Date();

  return (
    announcement.status === "Published" &&
    (!announcement.publishAt ||
      new Date(announcement.publishAt) <= now) &&
    (!announcement.expiresAt ||
      new Date(announcement.expiresAt) >= now)
  );
};

export const getAnnouncementVisibilityFilter = () => {
  const now = new Date();

  return {
    status: "Published",
    $and: [
      {
        $or: [
          { publishAt: null },
          { publishAt: { $exists: false } },
          { publishAt: { $lte: now } },
        ],
      },
      {
        $or: [
          { expiresAt: null },
          { expiresAt: { $exists: false } },
          { expiresAt: { $gte: now } },
        ],
      },
    ],
  };
};

export const getPublishedAt = (publishAt) => {
  if (!publishAt) return new Date();

  const scheduledDate = new Date(publishAt);

  return scheduledDate > new Date()
    ? scheduledDate
    : new Date();
};