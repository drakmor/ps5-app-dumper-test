#ifndef INSTALL_PROGRESS_H
#define INSTALL_PROGRESS_H

typedef struct {
    int percent;       /* 0-100 of app.pkg present; -1 when unknown */
} install_progress_t;

/* Read <root>/<title_id>/app.pbm. This is package coverage, not an estimate
   of installation activity or of PlayGo's required chunks. */
void install_progress_read(const char *root, const char *title_id,
                           install_progress_t *out);

#endif
